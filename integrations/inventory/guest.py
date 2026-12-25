"""Private Linux inventory client. Only accepts one Cargo.lock on stdin."""
import base64
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time
import tomllib
import uuid

ROOT = Path("/var/lib/scorch-inventory")
ENGINE = Path("/opt/scorch-inventory/scorchkit")
DATABASE = "postgresql:///scorch_inventory?host=/var/run/postgresql"
LIMIT = 1048576


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    info = path.lstat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077 and
            (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)), "unsafe storage")


def audit(event, digest):
    with open("audit.log", "a") as log:
        log.write(f"{int(time.time())} {event} {digest}\n")
        log.flush()
        os.fsync(log.fileno())


def profile():
    path = Path("identity.json")
    if not path.exists():
        require(not Path("objects").exists(), "existing cell lacks its identity")
        identity = dict(project=str(uuid.uuid4()), engagement=str(uuid.uuid4()),
                        key=base64.b64encode(secrets.token_bytes(32)).decode())
        with path.open("x") as f:
            json.dump(identity, f)
            f.flush()
            os.fsync(f.fileno())
    private(path)
    ids = json.loads(path.read_text())
    objects = ROOT / "objects"
    objects.mkdir(exist_ok=True)
    private(objects)
    project = str(uuid.UUID(ids["project"]))
    engagement = str(uuid.UUID(ids["engagement"]))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = ROOT / "team.toml"
    config.write_text(f'''
[team]
bind="127.0.0.1:{port}"
tls_termination="trusted_reverse_proxy"
allowed_hosts=["inventory.localhost"]
allowed_origins=["https://inventory.localhost"]
max_body_bytes={LIMIT}
[[team.cells]]
cell_id="inventory"
organization_id="local"
project_id="{project}"
database_url_env="SCORCHKIT_TEAM_INVENTORY_DB"
object_root="{objects}"
write_key_id="local"
[team.cells.retention]
object_days=90
[team.cells.engagement]
id="{engagement}"
name="Local release inventory"
enabled=true
[team.cells.engagement.policy]
allowed_scope=[{{kind="path_prefix",value="{objects}"}}]
denied_scope=[]
capabilities=["local-state","code-scan"]
effects=["passive","active-safe"]
[[team.cells.keys]]
key_id="local"
key_env="SCORCHKIT_TEAM_INVENTORY_KEY"
[[team.bindings]]
subject="inventory-operator"
cell_id="inventory"
role="operator"
token_env="SCORCHKIT_TEAM_INVENTORY_TOKEN"
''')
    token = secrets.token_hex(32)
    env = dict(PATH="/usr/bin:/bin", HOME=str(ROOT), DATABASE_URL=DATABASE,
               SCORCHKIT_TEAM_INVENTORY_TOKEN=token, SCORCHKIT_TEAM_REVIEW_TOKEN=token,
               SCORCHKIT_TEAM_INVENTORY_KEY=ids["key"], SCORCHKIT_TEAM_INVENTORY_DB=DATABASE)
    command = [str(ENGINE), "--config", str(config)]
    if not Path("ready").exists():
        subprocess.run(command + ["db", "migrate"], env=env, stdout=subprocess.DEVNULL,
                       check=True, timeout=40)
        subprocess.run(["/usr/bin/psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-d", "scorch_inventory",
                        "-c", f"INSERT INTO projects(id,name) VALUES ('{project}', 'ScorchKit') "
                        "ON CONFLICT (id) DO NOTHING"], env=env, check=True, timeout=6)
        Path("ready").touch()
    return command, env, port


def finish(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def retain(command, env, port, data, digest):
    # The backend is local to the guest. No external listener or proxy.
    proc = subprocess.Popen(command + ["team-api"], stdout=subprocess.DEVNULL, env=env)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        for _ in range(100):
            require(proc.poll() is None, "inventory storage failed to start")
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                time.sleep(.06)
        require(conn.sock and proc.poll() is None, "inventory storage unavailable")
        conn.request("PUT", "/v1/team/objects/report", data, {
            "Host": "inventory.localhost", "Content-Type": "application/octet-stream",
            "Authorization": "Bearer " + env["SCORCHKIT_TEAM_INVENTORY_TOKEN"]})
        response = conn.getresponse()
        require(response.status in (200, 201), f"retention failed ({response.status})")
        require(json.loads(response.read(16384))["objectId"] == digest, "storage mismatch")
        conn.close()
    finally:
        finish(proc)


def review(command, env, digest, count, record):
    name = "lock-" + digest[:55]
    proc = subprocess.Popen(command + ["review", name, "--managed", digest, "--module", "cargo_lock"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    seq = 0

    def rpc(method, params, notice=False):
        nonlocal seq
        seq += 1
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if not notice:
            msg["id"] = seq
        proc.stdin.write(json.dumps(msg).encode() + b"\n")
        proc.stdin.flush()
        if notice:
            return
        line = proc.stdout.readline(4 * LIMIT)
        require(line.endswith(b"\n"), "truncated review")
        reply = json.loads(line)
        require(reply.get("id") == seq and "result" in reply, "invalid inventory RPC")
        return reply["result"]

    def call(tool, args):
        handle = record.begin(0, tool, args)
        try:
            result = rpc("tools/call", dict(name=tool, arguments=args))
            require(not result.get("isError"), "review rejected")
        except Exception:
            record.end(handle, dict(reason="review_rejected"), "failed")
            raise
        record.end(handle, result)
        return result["structuredContent"]

    def step(action, prior=None):
        request = dict(name=name, action=action)
        if prior:
            request.update(run_id=prior["review"]["run"]["task"]["run_id"], revision=prior["revision"])
        record = call("review_step", {"request_json": json.dumps(request)})
        require(record["name"] == name and record["review"]["run"]["task"]["target_id"] == digest,
                "foreign inventory review")
        return record

    try:
        rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                               clientInfo=dict(name="inventory", version="1")))
        rpc("notifications/initialized", {}, True)
        tools = rpc("tools/list", {})["tools"]
        require(sorted(t["name"] for t in tools) == ["review_catalog", "review_step"], "wrong service")
        catalog = call("review_catalog", {})
        require(catalog["available"] == ["cargo_lock"] and catalog["artifact"] == digest and
                catalog["pinned_module"] == "cargo_lock", "review unavailable")
        # The managed service replays identical edits against the original parent.
        snapshot = step(dict(kind="open", module="cargo_lock", artifact=digest,
                             objective="Count package entries in the retained Cargo.lock"))
        snapshot = step(dict(kind="select", module="cargo_lock"), snapshot)
        snapshot = step(dict(kind="collect", revision=digest), snapshot)
        observed = snapshot["events"][-1]["observed"]
        citation = sha(f"inventory/v1:cargo_lock:{digest}:{count}".encode())
        require(observed == dict(packages=count, origin="observed_lockfile", citation=citation)
                and snapshot["review"]["citation"] == citation, "independent tally differs")
        snapshot = step(dict(kind="evaluate", citation=citation,
                             assessment="The local package count agrees with a separate TOML tally."), snapshot)
        snapshot = step(dict(kind="close", outcome="achieved", reason="Package count reconciled"), snapshot)
        current = step(dict(kind="show"))
        run_id = snapshot["review"]["run"]["task"]["run_id"]
        require(current["review"]["run"]["task"]["run_id"] == run_id and
                current["revision"] == snapshot["revision"] and current["review"]["outcome"] == "achieved"
                and current["review"]["citation"] == citation, "inventory revision changed")
        return dict(run_id=run_id, citation=citation, revision=current["revision"], review=name,
                    import_only=[dict(name=item["tool"], installed=item["installed"])
                                 for item in catalog["modules"]["tools"]
                                 if item["tool"] in ("syft", "trivy") and item["can_execute"] is False])
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=4)
        finally:
            finish(proc)


def main():
    os.umask(0o077)
    private(ROOT)
    os.chdir(ROOT)
    with open("lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        audit("inventory-open", "-")
        data = sys.stdin.buffer.read(LIMIT + 1)
        require(0 < len(data) <= LIMIT, "invalid inventory size")
        digest = sha(data)
        lockfile = tomllib.loads(data.decode())
        packages = lockfile["package"]
        require(type(lockfile["version"]) is int and 1 <= lockfile["version"] <= 4
                and isinstance(packages, list) and packages and
                all(isinstance(p[k], str) and p[k].strip() for p in packages for k in ("name", "version")),
                "invalid lockfile")
        names = {p["name"] for p in packages}
        audit("inventory-retain", digest)
        cmd, env, port = profile()
        retain(cmd, env, port, data, digest)
        audit("inventory-review", digest)
        writer = runpy.run_path(str(Path(__file__).with_name('observability.py')))['Record']
        record = writer(ROOT, 'guest', digest, [value for key, value in env.items()
                                              if key.endswith(('_TOKEN', '_KEY', '_DB', '_URL'))])
        record.open('GUEST', 'local')
        try:
            result = review(cmd, env, digest, len(packages), record)
        except Exception:
            if not record.failed:
                record.close(0, 'failed', {})
                record.seal()
            raise
        record.close(0, 'returned', dict(packages=len(packages), citation=result['citation']))
        result['record'] = record.seal()
        audit("inventory-record", result['record']['sha256'])
        result.update(digest=digest, packages=len(packages), distinct=len(names))
        audit("inventory-confirmed", digest)
        print(json.dumps(result))


if __name__ == "__main__":
    def deadline(*_):
        raise TimeoutError("inventory deadline")

    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, deadline)
    signal.alarm(75)
    try:
        main()
    except Exception as error:
        print("Inventory unavailable.", type(error).__name__, file=sys.stderr)
        sys.exit(1)
