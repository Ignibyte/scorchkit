#!/usr/bin/python3 -I
"""TICKET-120 - the single source of truth for the operator's delegated tool allowlist.

The engine is the authority on what an engagement may DO. This maps the engagement's
granted capabilities to the exact red MCP tool NAMES the operator is permitted to call, so
the launcher can confine the model's runtime surface to exactly the manager-delegated set.
A capability with no executable worker (e.g. credential-use) contributes no tool.

Prints the allowlist as a comma-separated list and exits 0; prints nothing and exits 3 when
the engagement delegates no runnable tool, so the launcher fails closed instead of running
the operator with an empty - or, worse, an unrestricted - surface.
"""
import json
import sys

# capability (scorchkit-policy kebab-case serde) -> the OMP MCP tool name it delegates.
# OMP namespaces an MCP tool as mcp__<server-with-dashes-as-underscores>_<tool>; the red
# server is "scorchkit-red" exposing tools "recon" and "web_request" (verified empirically
# against omp 19.8.4 render-system). credential-use has no executor, so it delegates nothing.
CAPABILITY_TOOLS = {
    'infra-scan': 'mcp__scorchkit_red_recon',
    'dast-scan': 'mcp__scorchkit_red_web_request',
}


def allowlist(capabilities):
    """Return the sorted, de-duplicated delegated tool names for these capabilities."""
    return sorted({CAPABILITY_TOOLS[c] for c in capabilities if c in CAPABILITY_TOOLS})


def allowlist_for(engagement_path):
    """Read an engagement JSON and return its delegated tool names."""
    with open(engagement_path, encoding='utf-8') as handle:
        data = json.load(handle)
    return allowlist(data.get('capabilities', []))


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.stderr.write('usage: confine.py <engagement.json>\n')
        raise SystemExit(2)
    tools = allowlist_for(sys.argv[1])
    if not tools:
        sys.stderr.write('confine: engagement delegates no runnable red tool\n')
        raise SystemExit(3)
    sys.stdout.write(','.join(tools))
