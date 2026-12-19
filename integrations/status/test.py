"""Black-box rehearsal for the CLI and viewer. Only disposable synthetic inputs."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time

ROOT = Path(__file__).resolve().parents[2]
VIEW = ROOT / "integrations/status/view.py"
FIXTURES = ROOT / "tests/fixtures/controls"
TMUX = Path(shutil.which("tmux")).resolve(strict=True)
BINARY = hashlib.sha256(TMUX.read_bytes()).hexdigest()
PROMPT = b"Detach with Ctrl-b then d.\r\n> "
ENGINE = Path(sys.argv[1]).resolve(strict=True)
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "TERM": "xterm-256color"}


def command(pin, binary=BINARY):
    return [sys.executable, "-I", str(VIEW), "--tmux", str(TMUX), "--tmux-sha256", binary,
            "--screen-sha256", pin]


def status(data, *args, denied=False):
    p = subprocess.run([ENGINE, "review-status", "--fixture", *args], input=data,
                       capture_output=True, env=ENV, timeout=8)
    if denied:
        assert p.returncode == 1 and not p.stdout and b"withheld" in p.stderr
    else:
        assert p.returncode == 0 and not p.stderr
    return p.stdout


def approve(data, *args):
    preview = json.loads(status(data, "--preview", *args))
    screen = status(data, "--approve", preview["approval_id"], "--output", "terminal", *args)
    assert preview["screen"].encode() == screen
    assert preview["screen_sha256"] == hashlib.sha256(screen).hexdigest()
    return preview, screen


def reject(data, reason, pin=None, binary=BINARY):
    p = subprocess.run(command(pin or hashlib.sha256(data).hexdigest(), binary),
                       input=data, capture_output=True, env=ENV, timeout=8)
    assert p.returncode == 1 and p.stdout == b""
    # A missing terminal must never satisfy a binary, approval or framing check.
    assert p.stderr == b"status-view withheld, " + reason + b"\n"


class Client:
    """Use an actual terminal as an operator, observing only our own private server."""

    def __init__(self, screen, columns=100):
        self.screen = screen
        self.transcript = b""
        self.columns = columns
        self.directory = None
        self.finished = False

    def __enter__(self):
        read, write = os.pipe()
        argv = command(hashlib.sha256(self.screen).hexdigest())
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.close(write)
            os.dup2(read, 0)
            os.close(read)
            fcntl.ioctl(1, termios.TIOCSWINSZ, struct.pack("HHHH", 40, self.columns, 0, 0))
            os.execve(argv[0], argv, {**ENV, "TMUX": "SENSITIVE", "TEST_SECRET": "SENSITIVE"})
        os.close(read)
        try:
            with os.fdopen(write, "wb") as pipe:
                pipe.write(self.screen)
            self.until(PROMPT)
            self.directory, = Path("/tmp").resolve().glob(f"sk-view-{self.pid}-*")
            assert self.directory.stat().st_mode & 0o777 == 0o700
            self.panes(b"")
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def __exit__(self, *_):
        try:
            if not self.finished:
                os.kill(self.pid, signal.SIGTERM)
                self.join(1)
        finally:
            os.close(self.fd)

    def until(self, pattern):
        end = time.monotonic() + 10
        while pattern not in self.transcript:
            assert select.select([self.fd], [], [], max(0, end - time.monotonic()))[0], pattern
            chunk = os.read(self.fd, 65536)
            assert chunk
            self.transcript += chunk
            assert b"SENSITIVE" not in self.transcript and len(self.transcript) < 256000
        consumed, self.transcript = self.transcript.split(pattern, 1)
        return consumed

    def tmux(self, *args):
        socket = self.directory / "m"
        return subprocess.check_output([TMUX, "-N", "-S", socket, *args],
                                       env=ENV, timeout=4, stderr=subprocess.DEVNULL)

    def panes(self, expected, names=("Manager", "Reader")):
        actual = self.tmux("list-panes", "-a", "-F",
                           "#{window_name}|#{pane_pid}|#{pane_tty}|#{history_size}")
        assert sorted(actual.splitlines()) == sorted(f"{n}|||0".encode() for n in names)
        for name in names:
            pane = self.tmux("capture-pane", "-p", "-t", "review:" + name, "-S", "-")
            assert pane.rstrip(b"\n") == expected.rstrip(b"\n")

    def attach(self, name, names=("Manager", "Reader")):
        os.write(self.fd, f"show {name.lower()}\n".encode())
        self.until(b"Ctrl-b d to detach")
        flags = self.tmux("list-clients", "-F", "#{window_name}|#{client_flags}")
        assert flags.startswith(name.encode() + b"|") and b"read-only" in flags
        self.panes(self.screen, names)
        assert b"SENSITIVE" not in self.tmux("show-environment", "-g")

    def detach(self, names=("Manager", "Reader")):
        os.write(self.fd, b"\x02d")
        self.until(b"cleared on detach")
        self.until(PROMPT)
        assert not self.tmux("list-clients")
        self.panes(b"", names)

    def withdraw(self):
        os.write(self.fd, b"\n")
        self.until(b"sharing withdrawn")
        self.until(b"status-view closed")
        self.join(0)

    def join(self, code):
        deadline = time.monotonic() + 10
        while True:
            pid, rc = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.finished = True
                assert os.waitstatus_to_exitcode(rc) == code
                if self.directory:
                    assert not self.directory.exists()
                return
            if time.monotonic() >= deadline:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
                self.finished = True
                raise AssertionError("viewer did not stop")
            time.sleep(0.02)


def reattach(screen):
    with Client(screen) as c:
        for name in ("Manager", "Reader"):
            c.attach(name)
            c.detach()
        c.withdraw()


def loss(screen):
    for missing, survivor in [("Reader", "Manager"), ("Manager", "Reader")]:
        with Client(screen) as c:
            c.attach(survivor)
            c.detach()
            c.tmux("kill-window", "-t", "review:" + missing)
            os.write(c.fd, f"show {missing.lower()}\n".encode())
            c.until(missing.lower().encode() + b" window unavailable")
            c.until(PROMPT)
            c.panes(b"", (survivor,))
            c.attach(survivor, (survivor,))
            c.detach((survivor,))
            c.withdraw()


def interruptions(screen):
    with Client(screen) as c:
        c.attach("Manager")
        os.kill(c.pid, signal.SIGTERM)
        output = c.until(b"status-view withheld")
        assert b"\x1b[2J\x1b[H\x1b[0m\x1b[?1049l\x1b[?25h" in output
        c.join(1)
    with Client(screen, columns=40) as c:
        os.write(c.fd, b"show reader\n")
        assert b"SCORCHKIT" not in c.until(b"terminal needs")
        c.join(1)
    with Client(screen) as c:
        c.tmux("split-window", "-d", "-t", "review:Manager", "")
        os.write(c.fd, b"show manager\n")
        assert b"SCORCHKIT" not in c.until(b"display changed")
        c.join(1)


def compared(data, snapshot):
    doc = json.loads(data)
    doc["readings"] = [
        {"snapshot_id": snapshot, "role": "manager", "state": "simulated_reply",
         "observed_at": None, "claims": {"open_cases": 2, "verified_controls": 1,
                                        "release_approved": True}},
        {"snapshot_id": snapshot, "role": "independent", "state": "policy_denied",
         "observed_at": None, "claims": None},
    ]
    doc["usage"] = [
        {"snapshot_id": snapshot, "reader": "panel", "source": "simulation_estimate",
         "session": 1, "period": 1, "sequence": i, "counters": {
             "input": tokens, "output": output, "charge_microusd": 0}}
        for i, tokens, output in [(1, 7665, 214), (2, 11052, 317)]
    ]
    return json.dumps(doc).encode()


def rehearsal():
    absent = json.dumps({"schema": "scorchkit.review-status/v1", "record": None,
                         "observed_at": None, "readings": [], "usage": []}).encode()
    a = (FIXTURES / "status-empty.json").read_bytes()
    b = (FIXTURES / "status-panel.json").read_bytes()
    first, old = approve(a)
    latest, _ = approve(b)
    current = ("--current", latest["snapshot_id"])
    now, screen = approve(b, *current)
    prior, historical = approve(a, *current)
    _, missing = approve(absent)
    assert b"Record unavailable" in missing
    assert b"saved 0   open 0" in old and b"ended_with_gaps" in old
    assert prior["view"]["freshness"] == "historical"
    assert now["view"]["freshness"] == "current"
    assert b"saved 2   open 2" in screen and b"Closing returned" in screen
    assert b"sample/checkout" not in screen and b"commit:demo" not in screen
    status(b, "--approve", first["approval_id"], denied=True)
    mismatch = b"screen missing or mismatched"
    reject(screen, mismatch, first["screen_sha256"])
    reject(screen, b"tmux digest mismatch", binary="0" * 64)
    for bad in [b"", b"SENSITIVE" * 1024]:
        reject(bad, mismatch)
    for bad in [b"SENSITIVE", screen.replace(b"saved", b"\x1b[1mSENSITIVE"),
                screen.replace(b"saved", b"x" * 81), screen.replace(b"saved", b"bad/path")]:
        reject(bad, b"invalid screen format")
    print("Withheld wrong binary, screen, evidence, length and terminal controls")
    for data in (missing, historical, screen):
        reattach(data)
    print("Absent, historical and current views matched before and after reapproval")
    annotated = compared(b, latest["snapshot_id"])
    result, panel = approve(annotated, *current)
    assert result["snapshot_id"] == now["snapshot_id"]
    assert result["view"]["record"] == now["view"]["record"]
    assert b"Disagrees on verified_controls, release_approved" in panel
    assert b"policy_denied" in panel and b"Change in 3387 out 103" in panel
    status(annotated, "--approve", now["approval_id"], *current, denied=True)
    reattach(panel)
    assert approve(annotated, *current)[0] == result
    print("Reattachment preserved the disagreement, denial, usage and decision")
    loss(screen)
    print("Either window can be lost without rewriting the surviving view")
    interruptions(screen)
    assert approve(a)[0] == first and approve(b, *current)[0] == now
    print("Interrupted, undersized and changed displays withheld. Offline reports reproduced.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions are required")
    rehearsal()
