#!/usr/bin/env python3
"""E2 case-file reconstructor prototype. Rebuilds scorchkit.casefile/v1 purely from the
on-disk observability files for an engagement. Run with -I. No writes, no network."""
import json, os, sys, glob


def load_jsonl(path):
    rows = []
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    return rows


def norm_params(c):
    # Stable key for "same action": tool + operation + the identifying params.
    keys = ("ports", "fingerprint", "method", "path", "port")
    return {k: c[k] for k in keys if k in c and c[k] is not None}


def action_key(c):
    return (c.get("tool"), c.get("operation") or c.get("intended"),
            json.dumps(norm_params(c), sort_keys=True))


def reconstruct(engagement_dir):
    sessions = sorted(d for d in glob.glob(os.path.join(engagement_dir, "*")) if os.path.isdir(d))
    manifest, findings, attempts = {}, [], []
    for s in sessions:  # newest last
        m = os.path.join(s, "manifest.json")
        if os.path.exists(m):
            manifest = json.load(open(m))
        for c in load_jsonl(os.path.join(s, "red-mcp-calls.jsonl")):
            attempts.append(dict(ts=c.get("ts"), tool=c.get("tool"),
                                 operation=c.get("operation") or c.get("intended"),
                                 outcome=c.get("outcome"), effect=c.get("effect"),
                                 ledger=c.get("ledger"), status=c.get("status"),
                                 params=norm_params(c), reason=c.get("reason"), _key=action_key(c)))
        lp = os.path.join(s, "ledger.json")
        if os.path.exists(lp):
            try:
                for run in json.load(open(lp)).get("runs", []):
                    rec = run.get("record", {})
                    auth = rec.get("authorization", {})
                    facts = rec.get("facts", {})
                    summary = facts.get("schema", "")
                    if "open" in facts:
                        summary = "open=%s fingerprint=%s" % (
                            [p.get("port") for p in facts.get("open", [])], facts.get("fingerprint"))
                    findings.append(dict(ledger=run.get("ordinal"), operation=auth.get("operation"),
                                         effect=auth.get("effect"), target=auth.get("target"),
                                         schema=facts.get("schema"), summary=summary,
                                         checksum=(run.get("checksum") or "")[:12]))
            except Exception as e:
                print("WARN ledger parse:", e, file=sys.stderr)
    denied = [a for a in attempts if a["outcome"] in ("denied", "rejected")]
    denied_keys = {a["_key"] for a in denied}
    for a in attempts:
        a.pop("_key", None)
    return dict(schema="scorchkit.casefile/v1", engagement=manifest.get("engagement"),
                target=(findings[0]["target"] if findings else None), goal=manifest.get("goal"),
                findings=findings, attempts=attempts, denied=denied,
                counts=dict(allowed=sum(a["outcome"] == "allowed" for a in attempts),
                            denied=len(denied), ledger_runs=len(findings)),
                final=manifest.get("final")), denied_keys


def summary_text(cf):
    lines = ["CASE FILE — %s (target %s)" % (cf["engagement"], cf["target"]),
             "GOAL: %s" % (cf["goal"] or "")[:120], "",
             "KNOWN (attested findings):"]
    for f in cf["findings"]:
        lines.append("  [L%s] %s %s — %s" % (f["ledger"], f["operation"], f["effect"], f["summary"]))
    lines.append("")
    lines.append("TRIED:")
    for a in cf["attempts"]:
        lines.append("  %s/%s -> %s%s" % (a["tool"], a["operation"], a["outcome"],
                                          (" [L%s]" % a["ledger"]) if a["ledger"] else ""))
    if cf["denied"]:
        lines.append("")
        lines.append("DO NOT RETRY (already refused):")
        for a in cf["denied"]:
            lines.append("  %s/%s %s — %s" % (a["tool"], a["operation"], a["params"], a["reason"]))
    return "\n".join(lines)


if __name__ == "__main__":
    cf, _ = reconstruct(sys.argv[1])
    if len(sys.argv) > 2 and sys.argv[2] == "--json":
        print(json.dumps(cf, indent=2))
    else:
        print(summary_text(cf))
