#!/usr/bin/python3 -I
"""Create a new private, project-scoped Codex example using only fictional input."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

GUIDE = """# Local inventory review

Use the project’s scorchkit_defense MCP tools to inspect the fictional inventory.
The inventory_scan tool measures entries. Use inventory_review for metadata gaps,
then report_verify for an exact comparison with the saved report. Include the
citation, number of entries, missing fields and comparison result in your answer.
Distinguish tool measurements from your interpretation. A missing tool or failed
check is an unresolved question. Say so if the tools are unavailable. Do not
claim a release passed, invent findings, edit the evidence or send it elsewhere.

The MCP session is bound to inventory.json and report.json at startup. Start a
fresh session after changing either. For a local check without any model, run
`scorchkit-defense review inventory.json --format cyclone_dx` and
`scorchkit-defense verify inventory.json --format cyclone_dx --report report.json`.
"""
SAMPLE = b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"demo-one"},{"type":"library","name":"demo-two"}]}\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    command = Path.home() / '.local/bin/scorchkit-defense'
    root = args.directory.absolute()
    if not command.is_file() or command.is_symlink() or os.path.lexists(root):
        sys.exit('Install the checker and choose a new directory.')
    os.umask(0o077)
    print('scorchkit-defense example requested', file=sys.stderr)
    root.mkdir(mode=0o700)
    root = root.resolve(strict=True)
    inventory = root / 'inventory.json'
    report = root / 'report.json'
    with inventory.open('xb') as stream:
        stream.write(SAMPLE)
    inputs = [str(inventory), '--format', 'cyclone_dx']
    subprocess.run([str(command), 'scan', *inputs, '--save', str(report)], check=True,
                   stdout=subprocess.DEVNULL, timeout=50)
    bound = [*inputs, '--report', str(report)]
    subprocess.run([str(command), 'verify', *bound], check=True, stdout=subprocess.DEVNULL,
                   timeout=50)
    with (root / 'AGENTS.md').open('x', encoding='utf-8') as stream:
        stream.write(GUIDE)
    (root / '.codex').mkdir()
    config = ('[mcp_servers.scorchkit_defense]\ncommand = ' + json.dumps(str(command), ensure_ascii=False)
              + '\nargs = ' + json.dumps(['mcp', *bound], ensure_ascii=False) + '\n')
    with (root / '.codex/config.toml').open('x', encoding='utf-8') as stream:
        stream.write(config)
    print('scorchkit-defense example completed', file=sys.stderr)
    print(root)


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.SubprocessError):
        sys.exit('The example did not complete. Inspect the new directory before retrying.')
