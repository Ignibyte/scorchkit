"""Publisher only. Build and verify an offline, one-version Apple silicon candidate."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("reader_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
LICENSE = "16c45f9d667442781f03fa198914cc39abcaa48ec5ed8f644643e554ca2fbf63"


def package(args):
    os.umask(0o077)
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("Choose an unused package location")
    if not re.fullmatch("[0-9a-f]{40}", args.source) or builder.checksum(args.notice) != LICENSE:
        raise ValueError("Expected a full source revision and the upstream 19.8.4 license")
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        release = builder.build(Path(work) / "build", args.reader, args.omp, args.source)
        installer = HERE / "installer"
        for label, item in [("LICENSE", builder.REPO / "LICENSE"), ("OMP-LICENSE", args.notice),
                            ("HELP.md", HERE / "HELP.md")]:
            shutil.copyfile(item, release / label)
            (release / label).chmod(0o400)
        subprocess.run(["/usr/bin/xcrun", "swiftc", "-O", "-warnings-as-errors", "-target",
                        "arm64-apple-macosx15.0", "-module-name", "ScorchKitInstall",
                        HERE / "Files.swift", *sorted(installer.glob("*.swift")), "-o", release / "Install"],
                       check=True, timeout=180)
        (release / "Install").chmod(0o500)
        key = subprocess.check_output(["node", installer / "seal.mjs", release, args.source],
                                      text=True, timeout=40).strip()
        subprocess.run([release / "Install", "verify", "--trust", key], check=True, timeout=30)
        identity = {"version": release.name, "source": args.source, "verification_key": key,
                    "manifest_sha256": builder.checksum(release / "manifest.json"),
                    "installer_sha256": builder.checksum(release / "Install")}
        release.rename(output)
        print(json.dumps(identity, sort_keys=True))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for flag in ("output", "reader", "omp", "notice"):
        cli.add_argument("--" + flag, type=Path, required=True)
    cli.add_argument("--source", required=True)
    package(cli.parse_args())
