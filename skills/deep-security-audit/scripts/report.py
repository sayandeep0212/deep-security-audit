#!/usr/bin/env python3
"""Gate and render the audit. Exit 0 ok, 1 findings at/above --fail-on, 2 invalid or incomplete."""
import argparse, json, sys
from pathlib import Path
from common import walk, digest, dump

SEV = ["critical", "high", "medium", "low", "info"]
STATUS = ["confirmed", "needs_review", "rejected"]


def check_findings(findings, repo: Path):
    errors, seen = [], set()
    if not isinstance(findings, list):
        return ["findings.json must be a JSON array"]
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"finding {i}: not an object")
            continue
        tag = str(f.get("id") or f"finding {i}")

        def err(msg):
            errors.append(f"{tag}: {msg}")

        if tag in seen:
            err("duplicate id")
        seen.add(tag)
        need = ["id", "title", "status", "severity", "file", "line"]
        need += {"confirmed": ["attacker", "impact", "trace", "evidence", "refutation", "fix"],
                 "needs_review": ["blocker"], "rejected": ["refutation"]}.get(f.get("status"), [])
        for k in need:
            if f.get(k) in (None, "", []):
                err(f"missing '{k}'")
        if f.get("status") not in STATUS:
            err(f"status must be one of {STATUS}")
        if f.get("severity") not in SEV:
            err(f"severity must be one of {SEV}")
        if f.get("file") and f.get("line") not in (None, ""):
            p = (repo / str(f["file"])).resolve()
            if not p.is_relative_to(repo) or not p.is_file():
                err("file is not inside the repository")
            elif not (isinstance(f["line"], int)
                      and 1 <= f["line"] <= len(p.read_text(errors="replace").split("\n"))):
                err("line does not exist in that file")
    return errors


def stale(unit, repo: Path):
    """Files of a unit that changed or vanished since the inventory."""
    return [f for f, h in unit.get("hashes", {}).items()
            if not (repo / f).is_file() or digest(repo / f) != h]


def open_items(ledger, out: Path = None):
    """Everything that makes the audit incomplete, plus the deferred units."""
    repo = Path(ledger["repo"])
    pending, deferred = [], []
    for u in ledger["units"]:
        names = ", ".join(u["files"][:3])
        changed = stale(u, repo)
        if changed:
            pending.append(f"{u['id']} CHANGED SINCE INVENTORY ({', '.join(changed[:3])})")
        elif u.get("status") == "deferred" and u.get("note"):
            deferred.append(f"{u['id']} deferred: {u['note']} ({names})")
        elif not (u.get("status") == "reviewed" and u.get("checked")):
            pending.append(f"{u['id']} NOT REVIEWED ({names})")
    known = {f for u in ledger["units"] for f in u["files"]}
    for f in walk(repo, exclude=out)[0]:
        if f["kind"] != "lockfile" and f["path"] not in known:
            pending.append(f"NEW FILE not in ledger: {f['path']}")
    return pending, deferred


def one_line(v):
    return " ".join(str(v).split()).replace("<", "&lt;")


def markdown(findings, ledger, pending, deferred):
    g = pending + deferred
    done = len(ledger["units"]) - sum(x.startswith("U") for x in g)
    lines = ["# Security audit report", "",
             f"Coverage: {done}/{len(ledger['units'])} units reviewed, "
             f"{len(ledger['skipped'])} paths excluded.", ""]
    for status, head in [("confirmed", "Confirmed"), ("needs_review", "Needs review (unproven)")]:
        items = sorted((f for f in findings if f["status"] == status),
                       key=lambda f: SEV.index(f["severity"]))
        lines += [f"## {head}: {len(items)}", ""]
        for f in items:
            lines += [f"### [{f['severity'].upper()}] {one_line(f['id'])}: {one_line(f['title'])}",
                      f"- Where: `{f['file']}:{f['line']}`"]
            for k, label in [("attacker", "Attacker"), ("impact", "Impact"), ("trace", "Trace"),
                             ("evidence", "Evidence"), ("refutation", "Tried to disprove"),
                             ("blocker", "Missing fact"), ("fix", "Fix"), ("test", "Regression test")]:
                v = f.get(k)
                if v:
                    lines.append(f"- {label}: " + one_line(" -> ".join(map(str, v)) if isinstance(v, list) else v))
            lines.append("")
    rejected = sum(f["status"] == "rejected" for f in findings)
    lines += [f"Rejected after checking: {rejected}", "", "## Not covered", ""]
    lines += [f"- {one_line(x)}" for x in g] or ["- All units reviewed."]
    lines += [f"- excluded: {one_line(s['path'])} ({s['reason']})" for s in ledger["skipped"]]
    lines += ["", "No report proves code is secure. This one covers only what is listed as reviewed."]
    return "\n".join(lines) + "\n"


def sarif(findings):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "deep-security-audit"}},
                      "results": [{"ruleId": str(f["id"]), "level": level[f["severity"]],
                                   "message": {"text": str(f["title"])},
                                   "locations": [{"physicalLocation": {
                                       "artifactLocation": {"uri": f["file"]},
                                       "region": {"startLine": f["line"]}}}]}
                                  for f in findings if f["status"] == "confirmed"]}]}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="audit-out")
    ap.add_argument("--fail-on", choices=SEV)
    a = ap.parse_args()
    out = Path(a.out).resolve()
    try:
        ledger = json.loads((out / "coverage.json").read_text())
        findings = json.loads((out / "findings.json").read_text())
    except (OSError, json.JSONDecodeError) as e:
        print(f"cannot read audit files: {e}", file=sys.stderr)
        sys.exit(2)
    errors = check_findings(findings, Path(ledger["repo"]))
    if errors:
        print("INVALID:\n  " + "\n  ".join(errors), file=sys.stderr)
        sys.exit(2)
    pending, deferred = open_items(ledger, out)
    (out / "REPORT.md").write_text(markdown(findings, ledger, pending, deferred))
    dump(out / "results.sarif", sarif(findings))
    print(f"wrote {out / 'REPORT.md'} and results.sarif")
    if pending:
        print("INCOMPLETE:\n  " + "\n  ".join(pending), file=sys.stderr)
        sys.exit(2)
    if a.fail_on:
        limit = SEV.index(a.fail_on)
        if any(f["status"] == "confirmed" and SEV.index(f["severity"]) <= limit for f in findings):
            sys.exit(1)


if __name__ == "__main__":
    main()
