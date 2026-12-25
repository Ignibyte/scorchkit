"""Prepare a private Mac OMP command without changing the shell or reader."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

root = Path(__file__).resolve().parent
repo = root.parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--installed-build', action='store_true',
                    help='select the private installed-build.json for the root inventory')
parser.add_argument('--verify-installed', action='store_true',
                    help='compare installed inventory commands to this checkout without running them')
options = parser.parse_args()
base = Path.home() / ".local/share/scorchkit-inventory"
os.umask(0o077)
if options.verify_installed:
    if not base.is_dir():
        raise SystemExit('Inventory check failed. No private installation found.')
else:
    base.mkdir(parents=True, exist_ok=True)
st = base.lstat()
if base.resolve() != base or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
    raise SystemExit("Use a private, owner-controlled candidate directory.")
assets = [root / name for name in ("review.py", "observability.py", "extension.ts", "manager.md")]
assets += [repo / ".agents/skills" / f"scorchkit-review-{role}/SKILL.md"
           for role in ("audit", "build")]
pins = {}
files = {}
for asset in assets:
    if not stat.S_ISREG(asset.lstat().st_mode):
        raise SystemExit("Expected a regular inventory asset.")
    data = asset.read_bytes()
    rel = asset.relative_to(repo)
    files[rel] = data
    pins[str(rel)] = hashlib.sha256(data).hexdigest()

# Keep the executable and the reviewed instructions together, separate from the checkout.
launcher = ("""#!/usr/bin/python3 -I
import hashlib, os, runpy, sys
from pathlib import Path
root = Path(__file__).resolve().parent
""" + f"pins = {pins!r}\n" + """
for rel, expected in pins.items():
    path = root / rel
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit("Inventory candidate changed. Restage from trusted sources.")
""" + f"os.environ['SCORCHKIT_INVENTORY_SOURCE'] = {str(repo)!r}\n" + """
client = runpy.run_path(str(root / 'integrations/inventory/review.py'))
""" + f"client['cli'](engine=Path(sys.argv[0]).name == 'scorchkit', installed_build={options.installed_build!r})\n")
files[Path('omp')] = launcher.encode()


def matches_installation():
    # Native OMP may be selected independently. Only the inventory pair must match.
    folder = Path.home() / '.local/bin'
    target = Path(os.readlink(folder / 'omp-inventory'))
    candidate = target.parent
    if (target.name != 'omp' or candidate.parent != base
            or not re.fullmatch(r'candidate-[a-z0-9_]+', candidate.name)
            or os.readlink(folder / 'scorchkit') != str(candidate / 'scorchkit')):
        return False
    info = candidate.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or os.readlink(candidate / 'scorchkit') != 'omp' or not os.access(target, os.X_OK)):
        return False
    for rel, expected in files.items():
        path = candidate / rel
        if path.resolve(strict=True) != path:
            return False
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_size != len(expected)):
            return False
        with path.open('rb') as source:
            if source.read(len(expected) + 1) != expected:
                return False
    return True


if options.verify_installed:
    try:
        current = matches_installation()
    except (OSError, RuntimeError):
        current = False
    if not current:
        raise SystemExit('Inventory check failed. Check installed links, checkout version and --installed-build selection.')
    print('Inventory check passed. Both commands match this checkout and build selection.')
    raise SystemExit(0)

dest = Path(tempfile.mkdtemp(prefix="candidate-", dir=base))
for rel, data in files.items():
    path = dest / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o500 if rel == Path('omp') else 0o400)
(dest / "scorchkit").symlink_to("omp")
reader = Path.home() / ".local/share/scorchkit-reader/current/omp"
if reader.is_file():
    (dest / "scorchkit-reader").symlink_to(reader)
print(dest)
