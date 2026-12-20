"""Build the Apple silicon saved-review application on the publisher's machine."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
ROLES = {
    "MANAGER": "manage-review", "TENANT": "review-tenancy", "SESSION": "review-session",
    "AUDIT": "review-audit", "BUILD": "review-build", "CLOSE": "review-close",
}
RUNTIME = "cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8"


def checksum(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1 << 20), b""):
            value.update(data)
    return value.hexdigest()


def build(destination, engine, runtime, revision=None):
    os.umask(0o077)
    versions = destination / "versions"
    if destination.exists() or destination.is_symlink():
        raise ValueError("Choose a fresh build directory")
    files = {
        "runtime": runtime, "scorchkit": engine, "extension.ts": HERE / "extension.ts",
        "A.json": REPO / "tests/fixtures/controls/status-empty.json",
        "B.json": REPO / "tests/fixtures/controls/status-panel.json",
    }
    for role, name in ROLES.items():
        files["skills/" + role + ".md"] = REPO / ".agents/skills" / ("scorchkit-" + name) / "SKILL.md"
    if any(not stat.S_ISREG(f.lstat().st_mode) for f in files.values()):
        raise ValueError("Expected regular release inputs")
    if checksum(runtime) != RUNTIME:
        raise ValueError("Expected the qualified Apple silicon OMP 19.8.4 binary")
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        temp = Path(work)
        release = temp / "release"
        (release / "skills").mkdir(parents=True)
        for target, source in files.items():
            shutil.copyfile(source, release / target)
            (release / target).chmod(0o500 if target in ("scorchkit", "runtime") else 0o400)
        (release / "NONE.json").write_text(json.dumps({
            "schema": "scorchkit.review-status/v1", "record": None,
            "observed_at": None, "readings": [], "usage": [],
        }))
        pins = {f.relative_to(release).as_posix(): checksum(f) for f in sorted(release.rglob("*")) if f.is_file()}
        if pins["runtime"] != RUNTIME:
            raise ValueError("Runtime changed while packaging")
        measured = {role: pins["skills/" + role + ".md"] for role in ROLES}
        result = subprocess.check_output([release / "scorchkit", "role-inventory"],
                                         cwd=temp, timeout=5, env={"HOME": str(temp)})
        if json.loads(result) != measured:
            raise ValueError("Role instructions differ from this reader build")
        identity = hashlib.sha256(json.dumps(pins, sort_keys=True).encode())
        if revision:
            identity.update(revision.encode("ascii"))
        sources = sorted(HERE.glob("*.swift"))
        for src in sources:
            identity.update(bytes.fromhex(checksum(src)))
        tag = identity.hexdigest()[:16]
        generated = temp / "Identity.swift"
        generated.write_text('let releaseName = "' + tag + '"\nlet releaseFiles = [\n' +
                             ''.join(f'    "{k}": "{v}",\n' for k, v in pins.items()) + ']\n')
        subprocess.run(["/usr/bin/xcrun", "swiftc", "-O", "-warnings-as-errors", "-target",
                        "arm64-apple-macosx15.0", "-module-name",
                        "ScorchKitReview", *sources, generated, "-o", release / "omp"], check=True)
        (release / "omp").chmod(0o500)
        versions.mkdir(parents=True)
        final = versions / tag
        release.rename(final)
        try:
            subprocess.run([final / "omp", "--check"], check=True)
        except BaseException:
            shutil.rmtree(destination)
            raise
        return final


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for flag in ("output", "reader", "omp"):
        cli.add_argument("--" + flag, type=Path, required=True)
    args = cli.parse_args()
    print(build(args.output.absolute(), args.reader, args.omp))
