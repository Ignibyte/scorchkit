"""Prepare a private Mac OMP command without changing the shell or reader."""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import tempfile

root = Path(__file__).resolve().parent
repo = root.parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--installed-build', action='store_true',
                    help='select the private installed-build.json for the root inventory')
options = parser.parse_args()
base = Path.home() / ".local/share/scorchkit-inventory"
os.umask(0o077)
base.mkdir(parents=True, exist_ok=True)
st = base.lstat()
if base.resolve() != base or st.st_uid != os.getuid() or st.st_mode & 0o077:
    raise SystemExit("Use a private, owner-controlled candidate directory.")
dest = Path(tempfile.mkdtemp(prefix="candidate-", dir=base))
assets = [root / name for name in ("review.py", "extension.ts", "manager.md")]
assets += [repo / ".agents/skills" / f"scorchkit-review-{role}/SKILL.md"
           for role in ("audit", "build")]
pins = {}
for asset in assets:
    if not stat.S_ISREG(asset.lstat().st_mode):
        raise SystemExit("Expected a regular inventory asset.")
    data = asset.read_bytes()
    rel = asset.relative_to(repo)
    path = dest / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o400)
    pins[str(rel)] = hashlib.sha256(data).hexdigest()

# Keep the executable and the reviewed instructions together, separate from the checkout.
launcher = dest / "omp"
launcher.write_text("""#!/usr/bin/python3 -I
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
launcher.chmod(0o500)
(dest / "scorchkit").symlink_to("omp")
reader = Path.home() / ".local/share/scorchkit-reader/current/omp"
if reader.is_file():
    (dest / "scorchkit-reader").symlink_to(reader)
print(dest)
