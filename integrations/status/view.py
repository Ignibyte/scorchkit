"""Show a single approved review-status screen in isolated, process-free tmux panes."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import termios

MAX_BYTES = 8192
LIFETIME = 300
ROLES = {"manager": "%1", "reader": "%2"}
ERASE = b"\x1b[2J\x1b[H"


class Withheld(Exception):
    """A local display decision. Messages are fixed, with no input data."""


def audit(event):
    print("status-view " + event, file=sys.stderr, flush=True)


def stop(_signum, _frame):
    raise Withheld("interrupted or expired")


def check(condition, message):
    if not condition:
        raise Withheld(message)


def executable(path, expected):
    check(path.is_absolute() and path.name == "tmux" and path == path.resolve(strict=True),
          "supply the absolute resolved tmux executable")
    info = path.stat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
          and not info.st_mode & 0o022 and 0 < info.st_size <= 64 * 1024 * 1024
          and os.access(path, os.X_OK), "untrusted tmux file")
    digest = hashlib.sha256()
    with path.open("rb") as binary:
        for part in iter(lambda: binary.read(65536), b""):
            digest.update(part)
    check(digest.hexdigest() == expected, "tmux digest mismatch")


def approved_screen(pin):
    check(not sys.stdin.isatty(), "supply approved terminal output on stdin")
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    check(0 < len(data) <= MAX_BYTES and hashlib.sha256(data).hexdigest() == pin,
          "screen missing or mismatched")
    lines = data.split(b"\n")
    check(lines[-1] == b"" and 4 <= len(lines) <= 81
          and all(re.fullmatch(rb"[a-zA-Z0-9 _+.,():-]{1,80}", line) for line in lines[:-1])
          and re.fullmatch(rb"SCORCHKIT    (synthetic|saved)    "
                           rb"(current|historical|unconfirmed|unavailable)    READ ONLY", lines[0])
          and lines[-2] == b"This summary grants no release approval.",
          "invalid screen format")
    return data


class Windows:
    def __init__(self, home, args, screen):
        self.home = home
        self.args = args
        self.socket = home / "m"
        self.env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "SHELL": "/bin/sh",
                    "TERM": "xterm-256color", "LANG": "C"}
        self.screen = screen.rstrip(b"\n")
        self.width = max(map(len, self.screen.splitlines())) + 1
        self.height = len(self.screen.splitlines()) + 2

    def run(self, *args, data=b"", tty=None):
        # Only the first call can start a server. Never inherit another socket or config.
        executable(self.args.tmux, self.args.tmux_sha256)
        cmd = [str(self.args.tmux), "-f", "/dev/null", "-S", str(self.socket)]
        if args[0] != "new-session":
            cmd.append("-N")
        if tty is not None:
            subprocess.run([*cmd, *args], cwd=self.home, env=self.env, stdin=tty, stdout=tty,
                           stderr=subprocess.DEVNULL, check=True, timeout=LIFETIME)
            return b""
        result = subprocess.run([*cmd, *args], cwd=self.home, env=self.env, input=data,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=5)
        check(len(result.stdout) <= MAX_BYTES, "unexpected display output")
        return result.stdout

    def start(self):
        # The bootstrap process receives no data. Only split-window with an empty
        # command creates a pane without a child on the supported tmux build.
        audit("starting isolated display")
        self.run("new-session", "-d", "-s", "review", "-n", "Manager",
                 "-x", str(self.width), "-y", str(max(8, self.height)), "/bin/sleep", "5",
                 ";", "set-option", "-g", "history-limit", "0",
                 ";", "set-option", "-g", "set-clipboard", "off",
                 ";", "set-option", "-g", "status-format[0]",
                 " ScorchKit  |  #W  |  Read only  |  Ctrl-b d to detach",
                 ";", "set-option", "-g", "status-style", "bg=colour23,fg=colour231,bold",
                 ";", "set-option", "-g", "window-size", "manual",
                 ";", "split-window", "-d", "-t", "review:0", "",
                 ";", "kill-pane", "-t", "%0",
                 ";", "split-window", "-d", "-t", "review:0", "",
                 ";", "break-pane", "-d", "-s", "%2", "-n", "Reader")
        check(self.available() == ROLES, "incomplete display")

    def available(self):
        rows = self.run("list-panes", "-a", "-F",
                        "#{session_name}|#{window_name}|#{pane_id}|#{pane_pid}|#{pane_tty}")
        actual = set(rows.decode("ascii").splitlines())
        # No process or tty can consume a displayed byte. Reject additional windows.
        present = {role: pane for role, pane in ROLES.items()
                   if f"review|{role.title()}|{pane}||" in actual}
        check(present and len(actual) == len(present)
              and not self.run("list-clients", "-F", "#{client_name}"), "display changed")
        for role in ROLES.keys() - present.keys():
            audit(role + " window unavailable")
        return present

    def paint(self, panes, screen):
        for pane in panes.values():
            self.run("display-message", "-I", "-t", pane,
                     data=ERASE + screen.replace(b"\n", b"\r\n"))
            self.run("clear-history", "-t", pane)
            capture = self.run("capture-pane", "-p", "-t", pane, "-S", "-")
            check(capture.rstrip(b"\n") == screen, "screen readback differs")

    def visit(self, tty):
        original = termios.tcgetattr(tty)
        while True:
            self.available()
            termios.tcflush(tty, termios.TCIFLUSH)
            tty.write(b"Recheck freshness and permission for both windows.\n"
                      b"Type 'show manager' or 'show reader' to approve. Enter alone closes.\n"
                      b"Detach with Ctrl-b then d.\n> ")
            choice = {b"show manager\n": "manager", b"show reader\n": "reader"}.get(tty.readline(32))
            if not choice:
                audit("sharing withdrawn")
                return
            panes = self.available()
            if choice not in panes:
                continue
            size = os.get_terminal_size(tty.fileno())
            check(size.columns >= self.width and size.lines >= self.height,
                  f"terminal needs at least {self.width} columns and {self.height} rows")
            audit("approved for both windows")
            if len(panes) == 1:
                # Preserve the approved pane byte for byte. The footer is local UI,
                # so a dated interpretation cannot imply a live second window.
                missing = "Reader" if choice == "manager" else "Manager"
                self.run("set-option", "-g", "status-format[0]",
                         f"{missing} lost | Prior readings historical | Ctrl-b d")
            for pane in panes.values():
                self.run("resize-window", "-t", pane, "-x", str(min(512, size.columns)),
                         "-y", str(min(200, size.lines - 1)))
            self.paint(panes, self.screen)
            try:
                self.run("attach-session", "-Er", "-t", "review:" + choice.title(), tty=tty)
            except (Withheld, OSError, subprocess.SubprocessError):
                # The interrupted tmux client may have died in the alternate screen.
                # Erase the last frame and restore normal display without touching history.
                tty.write(ERASE + b"\x1b[0m\x1b[?1049l\x1b[?25h")
                raise
            finally:
                termios.tcsetattr(tty, termios.TCSANOW, original)
                self.paint(self.available(), b"")
            audit("cleared on detach")

    def close(self):
        if self.socket.exists():
            self.run("kill-server")
        audit("closed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tmux", required=True, type=Path, help="resolved absolute tmux path")
    parser.add_argument("--tmux-sha256", required=True, help="independently checked binary digest")
    parser.add_argument("--screen-sha256", required=True, help="approved preview screen digest")
    args = parser.parse_args()
    os.umask(0o077)
    for name in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(name, stop)
    signal.alarm(10)
    screen = approved_screen(args.screen_sha256)
    executable(args.tmux, args.tmux_sha256)
    audit("screen and executable matched")
    signal.alarm(LIFETIME)
    parent = Path("/tmp").resolve(strict=True)
    check(sys.stdout.isatty() and os.tcgetpgrp(1) == os.getpgrp(),
          "use a foreground terminal for the display")
    # macOS tmux needs the actual foreground device name.
    with open(os.ttyname(1), "r+b", buffering=0) as tty, tempfile.TemporaryDirectory(
            dir=parent, prefix=f"sk-view-{os.getpid()}-") as directory:
        viewer = Windows(Path(directory), args, screen)
        try:
            viewer.start()
            viewer.visit(tty)
        finally:
            signal.alarm(0)
            viewer.close()


if __name__ == "__main__":
    try:
        main()
    except Withheld as error:
        audit("withheld, " + str(error))
        sys.exit(1)
    except (OSError, subprocess.SubprocessError, UnicodeError, termios.error):
        audit("withheld, local display unavailable")
        sys.exit(1)
