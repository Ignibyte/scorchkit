"""Fixed local Docker operations for a single verified project."""
import hashlib
import json
import os
from pathlib import Path
import resource
import secrets
import shutil
import subprocess
import tempfile
import time

from files import CLI, LOCAL, RELEASE, ROOT, child, encode, read, require, write


FOOTPRINT_DENIALS = {
    b'footprint-denied input': 'Check the declaration format, project ID and inventory reference.',
    b'footprint-denied parent': 'Stale parent. Read the current footprint and preview again.',
    b'footprint-denied approval': 'Missing, expired or mismatched approval. Preview the exact file again.',
    b'footprint-denied revision': 'Choose an existing revision and an earlier comparison point.',
    b'footprint-denied pending': 'Pending preview limit reached. Wait for earlier approvals to expire.',
    b'footprint-denied full': 'The project has reached its footprint history limit.',
}


def limit_output():
    resource.setrlimit(resource.RLIMIT_FSIZE, (3 << 20, 3 << 20))


class Docker:
    def __init__(self, uid):
        self.uid = uid
        self.name = 'sk' + uid
        self.binary = shutil.which('docker')
        require(self.binary and Path(self.binary).is_absolute(), 'Docker CLI required')
        docker = Path(self.binary).resolve(strict=True)
        info = docker.stat()
        require(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022, 'Use a trusted Docker CLI')
        self.binary = str(docker)
        self.env = {k: os.environ[k] for k in ('PATH', 'HOME', 'DOCKER_CONFIG', 'DOCKER_CONTEXT',
                                               'DOCKER_HOST', 'TMPDIR', 'XDG_RUNTIME_DIR') if k in os.environ}
        self.env.update(PROJECT_ID=uid, LANG='C', DOCKER_CLI_HINTS='false')
        host = self.env.get('DOCKER_HOST') or self.run(
            'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}').decode().strip()
        require(host.startswith('unix:///'), 'Use a local Docker context with a Unix socket')
        self.env.pop('DOCKER_CONTEXT', None)
        self.env['DOCKER_HOST'] = host

    def run(self, *args, data=b'', timeout=25, optional=False):
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            p = subprocess.run([self.binary, *args], cwd=ROOT, env=self.env, input=data,
                               stdout=out, stderr=err, preexec_fn=limit_output, timeout=timeout)
            if p.returncode and optional:
                return b''
            if p.returncode and args[0] == 'exec':
                err.seek(0)
                reason = FOOTPRINT_DENIALS.get(err.readline(80).strip())
                if reason:
                    raise ValueError(reason)
            require(not p.returncode, 'Docker ' + args[0] + ' failed. Check local Docker, the kit and project status.')
            require(out.tell() < 3 << 20, 'Output limit reached')
            out.seek(0)
            return out.read()

    def compose(self, *args, **options):
        return self.run('compose', '--env-file', '/dev/null', '--project-name', self.name,
                        '--file', str(ROOT / 'compose.yaml'), *args, **options)

    def image(self, which):
        image = RELEASE['images'][which]
        def identity():
            return self.run('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', image['image'],
                            optional=True).decode().strip()
        actual = identity()
        if not actual:
            bundle = CLI.parent / image['file']
            require(bundle.is_file() and not bundle.is_symlink(), 'Install the complete release kit')
            sha = hashlib.sha256()
            with bundle.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b''):
                    sha.update(chunk)
            require(sha.hexdigest() == image['checksum'], 'Unexpected image archive checksum')
            self.run('load', '--input', str(bundle), timeout=300)
            actual = identity()
        require(actual == image['id'] + ' ' + RELEASE['platform'],
                'Installed image differs from the pinned release or architecture')
        return image['image']

    def preflight(self):
        actual = self.run('version', '--format', '{{.Server.Os}}/{{.Server.Arch}}').decode().strip()
        require(actual == RELEASE['platform'], 'Keep the native platform of the verified kit')
        self.run('compose', 'version')
        verified = {}
        for name in ('worker', 'runtime', 'builder', 'database'):
            self.image(name)
            verified[name] = RELEASE['images'][name]['id']
        return dict(platform=actual, images=verified, signature='local_build', publisher='unverified')

    def stopped(self):
        marker = child(ROOT, '.scorchkit/storage.json')
        require(read(marker) == self.storage(), 'Original storage unavailable. Preserve the previous kit and volume.')
        running = self.run('ps', '-q', '--filter', 'label=com.docker.compose.project=' + self.name)
        require(not running.strip(), 'Stop this project with its current kit before switching versions')

    def storage(self):
        volume = self.run('volume', 'inspect', '--format', '{{.CreatedAt}}', self.name + '_records',
                          optional=True).decode().strip()
        require(volume, 'Original project storage missing. Check your Docker context and backups.')
        return encode(dict(project=self.uid, volume_created=volume))

    def up(self):
        marker = child(ROOT, '.scorchkit/storage.json')
        resume = os.path.lexists(marker)
        if resume:
            require(read(marker) == self.storage(), 'Wrong project storage. Check the Docker context.')
        else:
            require(not os.path.lexists(LOCAL / 'context.json'), 'Missing project storage binding')
        self.preflight()
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db', timeout=140)
        operator = LOCAL / 'operator.key'
        if not os.path.lexists(operator):
            write(operator, secrets.token_hex(32).encode(), True)
        key = read(operator, 64)
        require(len(key) == 64 and not operator.stat().st_mode & 0o077, 'Invalid private operator key')
        self.compose('exec', '-T', 'db', 'psql', '-X', '-U', 'postgres', '-d', 'postgres',
                     '-v', 'ON_ERROR_STOP=1', '-v', 'project=' + self.uid, '-v', 'operator=' + hashlib.sha256(key).hexdigest(), '-f', '-',
                     data=read(child(ROOT, '.scorchkit/migrate.sql')))
        if not resume:
            write(marker, self.storage(), True)
        self.compose('up', '-d', '--wait', '--wait-timeout', '70', 'engine', timeout=95)
        return self.request('status')

    def down(self):
        require(read(child(ROOT, '.scorchkit/storage.json')) == self.storage(), 'Wrong project storage')
        self.compose('down', '--timeout', '12', timeout=50)
        write(LOCAL / 'context.json', encode(dict(project=self.uid, state='stopped')))
        return {'project': self.uid, 'state': 'stopped', 'records': 'retained'}

    def service(self, name):
        container = self.compose('ps', '-q', name).decode().strip()
        require(container and container.isalnum(), 'Project stopped. Run scorchkit-project up')
        return container

    def healthy(self, container, component):
        # Keep inspection to the service identity and readiness fields. Never request its environment.
        fields = ('{{.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}'
                  '{{range .Mounts}}{{println}}{{.Destination}} {{.Type}} {{.Name}} {{.RW}}{{end}}')
        identity, *mounts = self.run('inspect', '--format', fields, container).decode().splitlines()
        expected = RELEASE['images'][component]['id'] + ' running healthy'
        database = component == 'database'
        access = 'true' if database else 'false'
        volumes = [f'/var/run/postgresql volume {self.name}_sockets {access}']
        if database:
            volumes.append(f'/var/lib/postgresql/data volume {self.name}_records true')
        # Match the complete mount set, including socket access. A nested mount can hide PGDATA.
        require(identity == expected and sorted(mounts) == sorted(volumes),
                'Check running ' + component + ' image, health and project storage')

    def request(self, action, *, verify_services=False, **params):
        require(read(child(ROOT, '.scorchkit/storage.json')) == self.storage(), 'Wrong project storage')
        container = self.service('engine')
        if verify_services:
            self.healthy(container, 'runtime')
            self.healthy(self.service('db'), 'database')
        else:
            actual = self.run('inspect', '--format', '{{.Image}}', container).decode().strip()
            require(actual == RELEASE['images']['runtime']['id'], 'Recreate the service with scorchkit-project up')
        answer = self.run('exec', '-i', container, 'scorchkit-runtime', 'request',
                          data=encode(dict(action=action, **params)))
        response = json.loads(answer)
        require(response.get('project') == self.uid, 'Wrong project response')
        if action in ('observe', 'status', 'restore'):
            write(LOCAL / 'context.json', encode(dict(response, state='ready', checked=int(time.time()))))
        return response

    def build(self, archive):
        image = self.image('builder')
        data = self.run('run', '--rm', '-i', '--platform', RELEASE['platform'],
                        '--pull=never', '--network=none', '--read-only',
                        '--security-opt=no-new-privileges', '--cap-drop=ALL', '--pids-limit=90',
                        '--memory=768m', '--cpus=2', '--tmpfs=/work:rw,uid=65534,gid=65534,size=96m',
                        '--tmpfs=/tmp:rw,size=16m', image, data=archive, timeout=120)
        require(data.startswith(b'\0asm') and len(data) <= 262144, 'Expected a small WebAssembly report')
        return data
