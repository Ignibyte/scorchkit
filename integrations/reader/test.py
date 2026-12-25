"""Black-box checks for an Apple silicon build, using a disposable terminal and synthetic data."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "tests/fixtures/controls"
TMUX = Path(shutil.which("tmux")).resolve(strict=True)
MARKER = "private-example-untouched"


def run(command, *args, cwd, data=b"", fail=False):
    p = subprocess.run([command, *args], cwd=cwd, input=data, capture_output=True, timeout=20,
                       env={"LANG": "en_US.UTF-8", "HOME": str(cwd), "PATH": "/usr/bin:/bin",
                            "SHELL": "/bin/sh", "TERM": "xterm-256color"})
    assert MARKER.encode() not in p.stdout + p.stderr
    if fail:
        assert p.returncode != 0 and not p.stdout, (command, args, p.returncode)
        return p.stderr.decode()
    assert p.returncode == 0, (command, args, p.stderr[:350])
    return p.stdout.decode()


@contextmanager
def session(tmp, app, project):
    # A separate socket, no user tmux configuration, no existing server interaction.
    tmux = [TMUX, "-f", "/dev/null", "-S", tmp / "ui.sock"]
    def call(*args):
        return run(*tmux, *args, cwd=project)

    def expect(question, *terms):
        if question:
            call("send-keys", "-l", "--", question)
            call("send-keys", "Enter")
        until = time.monotonic() + 18
        while time.monotonic() < until:
            screen = call("capture-pane", "-p")
            assert MARKER not in screen
            if all(t in screen for t in terms):
                return screen
            time.sleep(0.08)
        raise AssertionError((terms, screen.strip()[-1800:]))

    entry = app if isinstance(app, list) else [app]
    call("new-session", "-d", "-x", "125", "-y", "40", "--", *entry)
    try:
        yield expect
        call("send-keys", "-l", "--", "/quit")
        call("send-keys", "Enter")
        until = time.monotonic() + 10
        while time.monotonic() < until:
            p = subprocess.run([*tmux, "has-session"], capture_output=True, timeout=4)
            if p.returncode == 1:
                return
            time.sleep(.1)
        raise AssertionError("OMP did not close the session")
    finally:
        subprocess.run([*tmux, "kill-server"], capture_output=True, timeout=4)


def exercise(tmp, release):
    first = tmp / "Project One"
    other = tmp / "Project Two"
    first.mkdir()
    other.mkdir()
    app = release / "omp"
    base = release.parents[1]
    def local(*args, **kw):
        return run(app, *args, cwd=first, **kw)

    assert "6 role files" in local("--check")
    assert "19.8.4" in local("--version")
    assert "enroll" in local("status", fail=True)
    local("enroll", "bad/name", fail=True)
    local("enroll", "Checkout")
    # Exercise authorization without provider access, even on a provisioned developer Mac.
    assert "0/0 requests" in local("limit", "0")
    local("limit", "13", fail=True)
    local("enroll", "Again", fail=True)
    local("unknown", fail=True)
    assert "Checkout" not in run(app, "status", cwd=other, fail=True)
    root, = (base / "projects").iterdir()
    panel = (FIXTURES / "status-panel.json").read_bytes()
    third = json.loads(panel)
    del third["record"]["panel"]
    saved = third["record"]["remediation"]["review"]
    saved["items"] = saved["items"][1:]
    saved["items"][0]["id"] = "imported:" + MARKER
    saved["total"] = len(saved["items"])
    third["snapshot_label"] = 23
    data = json.dumps(third).encode()
    example = ["review-status", "--fixture", "--preview"]
    for raw in (panel, data, (FIXTURES / "status-empty.json").read_bytes()):
        expected = run(CLI, *example, data=raw, cwd=tmp)
        assert expected == run(release / "scorchkit", *example, data=raw, cwd=tmp)
    assert json.loads(run(CLI, *example, data=data, cwd=tmp))["view"]["record"]["open_cases"] == 1
    local("import", "new", "--expect-plan", "1"*64, "--implementation", "2"*64, fail=True, data=data)
    for bad in (b"{}", data + b" " * 1048576, b"invalid"):
        local("import", "new", "--fixture", fail=True, data=bad)
    local("import", "B", "--fixture", fail=True, data=data)
    no_export = json.loads(data)
    del no_export["record"]["remediation"]
    no_export["snapshot_label"] = 39
    view = local("import", "plan", "--fixture", data=json.dumps(no_export).encode())
    assert "No case export supplied" in view and "unknown open, unknown saved" in view
    local("import", "new", "--fixture", data=data)
    assert "Review NEW" in local("status")
    assert "2 open, 2 saved" in local("select", "b")
    local("select", "does-not-exist", fail=True)
    run(app, "enroll", "Another", cwd=other)
    # A copied project file cannot activate a different project. Restore its own state afterwards.
    second, = [d for d in (base / "projects").iterdir() if d != root]
    state = second / "project.json"
    before = state.read_bytes()
    state.write_bytes((root / "project.json").read_bytes())
    assert "does not match" in run(app, "status", fail=True, cwd=other)
    state.write_bytes(before)
    foreign = run(app, "status", cwd=other)
    assert "Another" in foreign and "Checkout" not in foreign
    with session(tmp, app, first) as ask:
        ask("", "Checkout", "Review B", "Snapshot 2", "2 open, 2 saved", "No release approval")
        assert "busy" in local("status", fail=True)
        ask("What is still open in the empty review?", "Review A", "0 open, 0 saved", "Processing is unknown")
        ask("What is still open?", "Review A", "0 of 4 controls verified", "No release approval")
        ask("Switch to the panel review. Can we close it?", "Review B", "2 open, 2 saved", "4 of 4 specialists")
        ask("Who answered?", "Tenancy, Session, Audit and Build")
        ask("Show source", "SCORCHKIT", "READ ONLY", "Page 1/")
        ask("next", "Usage unknown", "Page 2/")
        ask("back", "History not_supplied", "Page 1/")
        ask("Switch to unavailable", "Review NONE", "counts are unknown")
        ask("switch to new", "Review NEW", "Snapshot 23", "1 open, 1 saved")
        ask("What evidence is missing?", "unexamined", "missing applicable citation")
        ask("Show source", "Snapshot 23", "saved 1   open 1", "READ ONLY")
    with session(tmp, app, first) as ask:
        ask("", "Review NEW", "1 open, 1 saved")
        ask("What changed since I closed OMP?", "Same selection. Same source.", "New records since closing OMP: 0.")
        result = ask("Show source for review UNKNOWN", "No change.")
        assert "READ ONLY" not in result
        ask("What am I reviewing?", "Review NEW", "Observed 2026-12-19", "1 open, 1 saved")
        ask("Show source for review A", "Review A", "saved 0   open 0", "READ ONLY")
    with session(tmp, app, other) as ask:
        second_view = ask("", "Another", "Review B", "2 open, 2 saved")
        assert "Checkout" not in second_view and "NEW" not in second_view
    assert "Review A" in local("status")
    local("select", "NEW")
    with session(tmp, app, first) as ask:
        ask("", "Review NEW", "1 open, 1 saved")
        ask("What changed since I closed OMP?", "The selection changed. Different source.")
    assert "Review B" in run(app, "status", cwd=other)
    disagreement = json.loads(panel)
    saved_view = json.loads(run(CLI, *example, data=panel, cwd=tmp))
    disagreement["readings"] = [{
        "snapshot_id": saved_view["snapshot_id"], "role": "manager",
        "state": "simulated_reply", "observed_at": None,
        "claims": {"open_cases": 0, "verified_controls": 4, "release_approved": True},
    }]
    wrong = local("import", "mistake", "--fixture", data=json.dumps(disagreement).encode())
    assert "simulated reply" in wrong and "disagrees on open cases, verified controls, release approved" in wrong
    assert "2 open, 2 saved" in wrong and "No release approval" in wrong
    local("select", "NEW")
    with session(tmp, app, first) as ask:
        ask("", "Review NEW", "1 open, 1 saved", "Live readers off")
        first_page = ask("preview manager", "Private preview. Nothing sent.", "Audience: Manager", "Open cases 1 of 1")
        offer = ask("next", "share ", "0/0 requests", "One request, 512 output tokens each")
        assert "short JSON object with reasoning effort set to none" in first_page + offer
        code = re.search(r"share [A-F0-9]{8}", offer).group()
        ask("switch to B", "Review B", "2 open, 2 saved")
        ask(code, "No current preview. Nothing sent.")
        ask("preview panel", "Audience: Manager, Tenancy, Session, Audit, Build, Closing")
        ask("decline session", "Declined: Session")
        ask("share invalid", "Invalid or expired confirmation.")
        ask("readings manager", "interrupted", "Confirmation expired or invalid")
        ask("preview panel", "Audience: Manager, Tenancy, Session, Audit, Build, Closing")
        ask("decline session", "Declined: Session", "Audience: Manager, Tenancy, Audit, Build")
        offer = ask("next", "0/0 requests", "share ", "Up to 4 requests, 512 output tokens each",
                    "short JSON object with reasoning effort set to none")
        blocked = re.search(r"share [A-F0-9]{8}", offer).group()
        ask(blocked, "budget exhausted", "Withheld by operator", "0/6 answered")
        ask(blocked, "No current preview. Nothing sent.")
    with session(tmp, app, first) as ask:
        ask("", "Review B", "0/6 answered")
        ask("readings 1 manager", "interrupted", "Confirmation expired or invalid")
        ask("readings session", "Withheld by operator", "Usage and charge unknown.")
        ask("readings closing", "Specialist did not answer")
        ask("show source", "saved 2   open 2", "READ ONLY")
        ask("switch to A", "Review A", "Live readers off")
        ask("readings", "No live readings")
        ask("switch to B", "Review B", "0/6 answered")
        ask("withdraw", "Sharing withdrawn")
        ask("readings", "Prior readings hidden.")
        ask("switch to unavailable", "counts are unknown")
        ask("preview panel", "known case counts. Nothing sent.")
        ask("switch to NEW", "Review NEW", "1 open, 1 saved")
    journal = root / "reports/readings.json"
    head = root / "state/reading-head.json"
    log = json.loads(journal.read_bytes())
    assert len(log["rounds"]) == 2 and all(r["withdrawn"] for r in log["rounds"])
    assert all("started" not in row for r in log["rounds"] for row in r["readings"])
    # A private crash fixture, after reservation and before the provider replied.
    interrupted = log["rounds"][-1]
    interrupted["withdrawn"] = False
    row = interrupted["readings"][0]
    # Future attempts count conservatively. Keep these checks stable across UTC midnight.
    attempt_time = time.time() - 978307200 + 120
    row.update(state="requesting", started=attempt_time)
    row.pop("observed")
    row.pop("reason")
    journal.write_bytes(json.dumps(log).encode())
    head.write_text(json.dumps({"next": hashlib.sha256(journal.read_bytes()).hexdigest()}))
    local("select", "B")
    with session(tmp, app, first) as ask:
        ask("", "Review B", "0/6 answered")
        ask("readings manager", "Previous session ended", "1/0 requests", "Usage and charge unknown.")
        ask("withdraw", "Sharing withdrawn")
    preserved = journal.read_bytes()
    journal.unlink()
    assert "Live history unavailable" in local("status") and "2 open, 2 saved" in local("status")
    local("limit", "12", fail=True)
    journal.write_bytes(preserved)
    journal.chmod(0o600)
    assert "Sharing withdrawn" in local("status")
    # A separate saved single-role result from a prior build. A length cutoff
    # still consumed the attempt and tokens, but supplied no usable answer.
    replay = json.loads(preserved)
    past = replay["rounds"][-1]
    stamp = attempt_time
    session_role = next(r for r in past["readings"] if r["role"] == "Session")
    cutoff = dict(session_role, state="failed", reason="Provider reported a length limit",
                  started=stamp, observed=stamp, usage={"prompt_tokens": 180, "completion_tokens": 512,
                  "prompt_tokens_details": {"cached_tokens": 0}})
    replay["rounds"].append(dict(past, created=stamp, withdrawn=False, release="a" * 16, readings=[cutoff]))
    journal.write_bytes(json.dumps(replay).encode())
    head.write_text(json.dumps({"next": hashlib.sha256(journal.read_bytes()).hexdigest()}))
    with session(tmp, app, first) as ask:
        ask("", "Review B", "0/1 answered")
        ask("readings Session", "earlier build", "Session  failed", "Provider reported a length limit",
            "180 in, 512 out, 0 cached", "Estimated USD 0.00084000")
        ask("readings 2", "Prior readings hidden.")
        ask("show source", "saved 2   open 2", "READ ONLY")
    # An earlier pin remains an attribution, never a choice for a new request.
    earlier = dict(replay["rounds"][-1], model="DeepSeek-V4.1-Flash")
    replay["rounds"].append(earlier)
    journal.write_bytes(json.dumps(replay).encode())
    head.write_text(json.dumps({"next": hashlib.sha256(journal.read_bytes()).hexdigest()}))
    mixed = journal.read_bytes()
    with session(tmp, app, first) as ask:
        ask("", "Review B", "0/1 answered")
        old = ask("readings 4", "DeepSeek-V4.1-Flash · earlier build",
                  "180 in, 512 out, 0 cached. Historical rate and estimate unknown.")
        assert "Estimated USD" not in old
        ask("readings 3", "DeepSeek-V4.1-Flash-1214-Derisked", "Estimated USD 0.00084000")
        ask("preview manager", "Private preview. Nothing sent.", "DeepSeek-V4.1-Flash-1214-Derisked")
        ask("next", "3/0 requests", "share ")
    assert journal.read_bytes() == mixed
    earlier["model"] = "unrecognized-model"
    journal.write_bytes(json.dumps(replay).encode())
    head.write_text(json.dumps({"next": hashlib.sha256(journal.read_bytes()).hexdigest()}))
    status = local("status")
    assert "Live history unavailable" in status and "2 open, 2 saved" in status
    local("limit", "12", fail=True)
    journal.write_bytes(mixed)
    head.write_text(json.dumps({"next": hashlib.sha256(mixed).hexdigest()}))
    local("select", "NEW")
    assert not any("reader-request-" in p.read_text() or "reader-credential" in p.read_text()
                   for p in (root / "decisions").glob("*.json"))
    assert all(MARKER not in p.read_text() and blocked not in p.read_text()
               for folder in ("decisions", "reports", "state") for p in (root / folder).glob("*.json"))
    events = [p.read_text() for p in (root / "decisions").glob("*.json")]
    assert events and all(MARKER not in e and "What changed" not in e for e in events)
    original = root / "records" / (hashlib.sha256(data).hexdigest() + ".json")
    assert original.read_bytes() == data
    original.write_bytes(panel)
    local("status", fail=True)
    original.unlink()
    original.symlink_to(release / "A.json")
    local("status", fail=True)
    original.unlink()
    local("status", fail=True)
    assert "Review A" in local("select", "a")
    role = release / "skills/SESSION.md"
    role.chmod(0o600)
    role.write_text("different instructions")
    assert "mismatch" in local("--check", fail=True)


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="sk-reader.", dir="/private/tmp") as directory:
        tmp = Path(directory)
        result = subprocess.check_output([sys.executable, "-I", HERE / "build.py", "--output",
                                          tmp / "base", "--reader", READER, "--omp", HOST], timeout=180)
        exercise(tmp, Path(result.decode().splitlines()[-1]))
    print("ScorchKit reader passed OMP, switches, source, restart, isolation, consent, limits, conflicts and tamper checks.")


if __name__ == "__main__":
    HOST, READER, CLI = [Path(p).absolute() for p in sys.argv[1:]]
    main()
