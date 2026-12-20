"""Try a new home and a separate upgrade using only signed packages and public commands."""

from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("test_terminal", HERE / "test.py")
terminal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(terminal)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@contextmanager
def change(path, suffix=b"\n"):
    data, mode = path.read_bytes(), path.stat().st_mode & 0o777
    path.chmod(0o600)
    path.write_bytes(data + suffix)
    try:
        yield
    finally:
        path.write_bytes(data)
        path.chmod(mode)


class Package:
    def __init__(self, tmp, mark, inputs):
        host, reader, license_file = [Path(value).absolute() for value in inputs]
        self.path = tmp / ("package " + mark)
        result = subprocess.check_output([sys.executable, "-I", HERE / "package.py", "--output", self.path,
                                          "--source", mark * 40, "--reader", reader, "--omp", host,
                                          "--notice", license_file], timeout=240)
        info = json.loads(result.splitlines()[-1])
        self.key, self.tag = info["verification_key"], info["version"]
        self.program = self.path / "Install"
        assert sha(self.program) == info["installer_sha256"]
        assert sha(self.path / "manifest.json") == info["manifest_sha256"]


class Account:
    def __init__(self, tmp, name, upgrade=False):
        self.home = tmp / name
        self.home.mkdir()
        self.bin = self.home / ".local/bin"
        self.app = self.home / ".local/share/scorchkit-reader"
        self.project = self.home / "Example Project"
        self.project.mkdir()
        self.profile = self.home / ".zshrc"
        self.env = {"LANG": "en_US.UTF-8", "SHELL": "/bin/zsh", "HOME": str(self.home), "PATH": "/usr/bin:/bin"}
        if upgrade:
            self.bin.mkdir(parents=True)
            self.profile.write_text('export PATH="$HOME/.local/bin:$PATH"\n')
            self.env["PATH"] = str(self.bin) + ":" + self.env["PATH"]

    def execute(self, command, fail=None, data=b""):
        p = subprocess.run(command, cwd=self.project, env=self.env, input=data, capture_output=True, timeout=45)
        if fail is not None:
            assert p.returncode != 0 and not p.stdout and fail in p.stderr.decode(), (p.returncode, fail, p.stderr[:240])
        else:
            assert p.returncode == 0, (p.returncode, p.stderr[:240])
        return p.stdout.decode()

    def invoke(self, package, action, *options, fail=None, key=None):
        return self.execute([package.program, action, "--trust", key or package.key, *options], fail=fail)

    def shell(self, command):
        return self.execute(["/bin/zsh", "-lic", command])

    def records(self):
        return {f.relative_to(self.app): sha(f) for f in self.app.glob("projects/*/records/*.json")}

    def active(self, package):
        assert (self.app / "current").readlink() == Path("versions") / package.tag
        assert self.shell("whence -p omp; whence -p scorchkit").splitlines() == [
            str(self.bin / name) for name in ("omp","scorchkit")]
        assert package.tag in self.shell("omp --check")
        assert len(json.loads(self.shell("scorchkit role-inventory"))) == 6

    def interrupt(self, package):
        proc = subprocess.Popen([package.program, "install", "--trust", package.key],
                                env=self.env, cwd=self.project, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            until = time.monotonic() + 20
            while time.monotonic() < until and proc.poll() is None:
                pending = list((self.app / "versions").glob(".prepare-*"))
                if pending:
                    proc.send_signal(signal.SIGSTOP)
                    assert pending[0].is_dir()
                    break
                time.sleep(0.005)
            else:
                raise AssertionError("Did not observe a staged copy before interrupting installation")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
        assert proc.returncode == -signal.SIGKILL

    def open_sample(self, tmp, package, reopened=False):
        cmd = ["/usr/bin/env", "-i", *(k + "=" + v for k, v in self.env.items()),
               "TERM=xterm-256color", "/bin/zsh", "-lic", "exec omp sample"]
        with terminal.session(tmp, cmd, self.project) as ask:
            expected = ("Review A", "0 open, 0 saved") if reopened else ("Review B", "2 open, 2 saved")
            view = ask("", "Example", *expected)
            assert "Tip:" not in view and str(tmp) not in view
            self.invoke(package, "uninstall", fail="busy")
            if not reopened:
                ask("switch to the empty review", "Review A", "0 open")
            ask("show source", "READ ONLY", "saved 0   open 0")

    def interrupted_state(self, **fields):
        # A persisted journal fixture lets the public installer see precise interruption points.
        path = self.app / "registry.json"
        state = json.loads(path.read_bytes())
        state.update(fields)
        path.write_text(json.dumps(state))


def check_fresh(tmp, first, second, third):
    user = Account(tmp, "clean")
    user.invoke(first, "verify", key=second.key, fail="signature")
    with change(first.path / "manifest.sig", b"x"):
        user.invoke(first, "install", fail="Invalid review file")
    with change(first.path / "manifest.json"):
        user.invoke(first, "install", fail="signature")
    with change(first.path / "skills/TENANT.md"):
        user.invoke(first, "install", fail="changed")
    assert not user.app.exists()
    assert "verified" in user.invoke(first, "verify")
    staged = Path(user.invoke(first, "prepare").strip())
    assert staged.is_dir() and not user.profile.exists() and not (user.bin / "omp").exists()
    user.env["PATH"] = ".:/usr/bin:/bin"
    user.invoke(first, "install", fail="relative or empty PATH")
    user.env["PATH"] = "/usr/bin:/bin"
    user.interrupted_state(installing=first.tag, shell=True)
    (user.app / "current").symlink_to("versions/" + first.tag)
    (user.bin / "scorchkit").symlink_to(user.app / "current/scorchkit")
    user.invoke(first, "install")
    user.active(first)
    assert "omp sample" in user.shell("omp")
    user.open_sample(tmp, first)
    user.execute([user.bin / "omp", "--configure-reader"], fail="Invalid reader credential", data=b"bad")
    user.shell("omp enroll Separate")
    user.shell("omp select A")
    original = user.records()
    assert len(original) == 6
    user.interrupt(second)
    user.active(first)
    assert user.records() == original
    pending = Path(user.invoke(second, "prepare").strip())
    assert not list((user.app / "versions").glob(".prepare-*"))
    user.active(first)
    with change(pending / "extension.ts"):
        user.invoke(second, "install", fail="changed")
        user.active(first)
    user.invoke(second, "install")
    user.active(second)
    assert "Review A" in user.shell("omp status") and original == user.records()
    user.invoke(third, "install")
    user.active(third)
    user.invoke(third, "rollback")
    user.active(second)
    user.invoke(second, "rollback")
    user.active(first)
    user.invoke(first, "rollback", fail="no earlier verified release")
    user.open_sample(tmp, first, reopened=True)
    assert "Review A" in user.shell("omp status") and original == user.records()
    with change(user.profile):
        user.invoke(first, "uninstall", fail="profile changed")
    user.invoke(first, "uninstall")
    assert not user.profile.exists() and not list(user.bin.iterdir())
    assert not list((user.app / "versions").iterdir()) and original == user.records()
    user.invoke(second, "install")
    user.active(second)
    user.open_sample(tmp, second, reopened=True)
    assert "Review A" in user.shell("omp status") and original == user.records()
    user.invoke(second, "uninstall")


def check_upgrade(tmp, first, second):
    user = Account(tmp, "upgrade", True)
    app = user.bin / "omp"
    other = user.bin / "scorchkit"
    # A native stand-in supplies a known previous command without credentials or a model.
    source = tmp / "old.swift"
    source.write_text('print("Previous chat")\n')
    subprocess.run(["/usr/bin/xcrun", "swiftc", source, "-o", app], check=True, timeout=90)
    source.unlink()
    app.chmod(0o700)
    previous = sha(app)
    settings = user.home / ".omp/config.yml"
    settings.parent.mkdir()
    settings.write_text("keep: intact\n")
    kept = sha(settings), sha(user.profile)
    other.write_text("unrelated")
    user.invoke(first, "install", fail="Existing scorchkit")
    assert other.read_text() == "unrelated"
    other.unlink()
    user.invoke(first, "install", fail="Existing OMP")
    user.invoke(first, "install", "--adopt", "0"*64, fail="Existing OMP")
    assert sha(app) == previous and not app.is_symlink()
    user.invoke(first, "install", "--adopt", previous)
    user.active(first)
    assert user.shell("omp").strip() == "Previous chat"
    user.shell("omp enroll Demo")
    user.shell("omp select A")
    original = user.records()
    user.invoke(second, "install")
    user.active(second)
    assert "Review A" in user.shell("omp status")
    assert user.shell('cd "$HOME" && omp').strip() == "Previous chat"
    user.invoke(second, "rollback")
    user.active(first)
    # Interrupted removal after the original command has been put back.
    user.interrupted_state(removing=first.tag)
    app.unlink()
    app.write_bytes((user.app / "original-omp").read_bytes())
    app.chmod(0o700)
    user.invoke(first, "install", fail="Removal was interrupted")
    altered = user.app / "versions" / second.tag / "skills/BUILD.md"
    with change(altered):
        output = user.invoke(first, "uninstall")
        assert "Retained 1 changed version" in output and altered.exists()
    assert sha(app) == previous and not app.is_symlink() and not other.is_symlink()
    assert user.shell("omp").strip() == "Previous chat"
    user.invoke(second, "install", "--adopt", previous)
    assert "Review A" in user.shell("omp status")
    user.invoke(second, "uninstall")
    assert sha(app) == previous and original == user.records()
    assert (sha(settings), sha(user.profile)) == kept


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="review-inst.") as work:
        tmp = Path(work)
        wrong = subprocess.run([sys.executable, "-I", HERE / "package.py", "--output", tmp / "rejected",
                                "--source", "1"*40, "--reader", sys.argv[2], "--omp", sys.argv[2],
                                "--notice", sys.argv[3]], capture_output=True, timeout=20)
        assert wrong.returncode != 0 and b"Expected the qualified Apple silicon OMP" in wrong.stderr
        assert not (tmp / "rejected").exists()
        a, b, c = (Package(tmp, mark, sys.argv[1:]) for mark in ("a","b","c"))
        check_fresh(tmp, a, b, c)
        check_upgrade(tmp, a, b)
    print("Signed installs, real sample, conflicting commands, interrupted update, rollback and reinstall passed.")


if __name__ == "__main__":
    main()
