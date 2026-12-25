#!/usr/bin/env python3
"""Gate and render the audit. Exit 0 ok, 1 findings at/above --fail-on, 2 invalid or incomplete."""
import argparse
import json
import sys
from pathlib import Path

from common import (
    dump,
    find_secrets,
    is_valid_evidence,
    redact_text,
    safe_resolve,
    strict_json_read,
    digest,
    walk,
)

SEV = ["critical", "high", "medium", "low", "info"]
STATUS = ["confirmed", "needs_review", "rejected"]


def check_findings(findings, repo: Path):
    errors, seen = [], set()
    if not isinstance(findings, list):
        return ["findings.json must be a JSON array"]
    repo = repo.resolve()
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

        status = f.get("status")
        need = ["id", "title", "status", "severity", "file", "line"]
        need += {
            "confirmed": ["attacker", "impact", "trace", "evidence", "refutation", "fix", "test"],
            "needs_review": ["blocker"],
            "rejected": ["refutation"],
        }.get(status, [])
        for k in need:
            if f.get(k) in (None, "", []):
                err(f"missing '{k}'")
        if status not in STATUS:
            err(f"status must be one of {STATUS}")
        if f.get("severity") not in SEV:
            err(f"severity must be one of {SEV}")
        if f.get("file") and f.get("line") not in (None, ""):
            p = safe_resolve(repo, str(f["file"]))
            if p is None:
                err("file is not inside the repository or is a symlink")
            elif not (isinstance(f["line"], int) and not isinstance(f["line"], bool)
                      and 1 <= f["line"] <= len(p.read_text(encoding="utf-8", errors="replace").split("\n"))):
                err("line does not exist in that file")
        # Never allow raw secrets in findings.json
        for field in ("title", "evidence", "refutation", "fix", "blocker", "impact"):
            val = f.get(field)
            if isinstance(val, str) and find_secrets(val):
                err(f"field '{field}' appears to contain a raw secret (redact it)")
    return errors


def stale(unit, repo: Path):
    """Files of a unit that changed, vanished, or became symlinks since inventory."""
    repo = repo.resolve()
    bad = []
    for f, h in unit.get("hashes", {}).items():
        p = safe_resolve(repo, f)
        if p is None or digest(p) != h:
            bad.append(f)
    return bad


def open_items(ledger, out: Path = None):
    """Everything making the audit incomplete, plus explicitly deferred units."""
    repo = Path(ledger["repo"]).resolve()
    pending, deferred = [], []
    for u in ledger["units"]:
        names = ", ".join(u["files"][:3])
        changed = stale(u, repo)
        if changed:
            pending.append(f"{u['id']} CHANGED SINCE INVENTORY ({', '.join(changed[:3])})")
        elif u.get("status") == "deferred" and u.get("note"):
            deferred.append(f"{u['id']} deferred: {u['note']} ({names})")
        elif u.get("status") != "reviewed":
            pending.append(f"{u['id']} NOT REVIEWED ({names})")
        elif not is_valid_evidence(u.get("checked")):
            pending.append(
                f"{u['id']} WEAK EVIDENCE in 'checked' (need specific file:line/symbol/check, not filler) ({names})"
            )
    known = {f for u in ledger["units"] for f in u["files"]}
    for f in walk(repo, exclude=out)[0]:
        if f["kind"] != "lockfile" and f["path"] not in known:
            pending.append(f"NEW FILE not in ledger: {f['path']}")
    return pending, deferred


def one_line(v):
    return redact_text(" ".join(str(v).split())).replace("<", "&lt;")


def _tool_warnings(leads_data):
    notes = []
    if not isinstance(leads_data, dict):
        return notes
    for tool, st in (leads_data.get("external") or {}).items():
        if st != "ran":
            notes.append(f"external scanner `{tool}`: {one_line(st)}")
    for ig in leads_data.get("ignore_files") or []:
        notes.append(f"target ignore/config file `{one_line(ig)}` present (may silence external scanners)")
    for err in leads_data.get("ast_errors") or []:
        notes.append(f"Python AST skipped: {one_line(err)}")
    ln = leads_data.get("lines_not_scanned") or []
    if ln:
        notes.append(f"{len(ln)} line(s) over 2000 chars not regex-scanned (e.g. {one_line(', '.join(ln[:3]))})")
    return notes


def markdown(findings, ledger, pending, deferred, leads_data=None):
    g = pending + deferred
    incomplete_ids = {x.split()[0] for x in g if x.startswith("U")}
    done = len(ledger["units"]) - len(incomplete_ids)
    confirmed_items = [f for f in findings if f["status"] == "confirmed"]
    high_plus = [f for f in confirmed_items if f["severity"] in ("critical", "high")]
    verdict = (
        f"Fix {', '.join(f['id'] for f in high_plus)} before shipping."
        if high_plus
        else ("Review confirmed findings below." if confirmed_items else "No confirmed defects in reviewed units.")
    )
    lines = [
        "# Security audit report",
        "",
        f"**Verdict:** {one_line(verdict)}",
        "",
        f"Coverage: {done}/{len(ledger['units'])} units reviewed with evidence, "
        f"{len(ledger['skipped'])} paths excluded.",
        "",
    ]
    for status, head in [("confirmed", "Confirmed"), ("needs_review", "Needs review (unproven)")]:
        items = sorted((f for f in findings if f["status"] == status), key=lambda f: SEV.index(f["severity"]))
        lines += [f"## {head}: {len(items)}", ""]
        for f in items:
            lines += [
                f"### [{f['severity'].upper()}] {one_line(f['id'])}: {one_line(f['title'])}",
                f"- Where: `{one_line(f['file'])}:{f['line']}`",
            ]
            for k, label in [
                ("attacker", "Attacker"), ("impact", "Impact"), ("trace", "Trace"),
                ("evidence", "Evidence"), ("refutation", "Tried to disprove"),
                ("blocker", "Missing fact"), ("fix", "Fix"), ("test", "Regression test"),
            ]:
                v = f.get(k)
                if v:
                    text = " -> ".join(map(str, v)) if isinstance(v, list) else v
                    lines.append(f"- {label}: " + one_line(text))
            lines.append("")
    rejected = sum(f["status"] == "rejected" for f in findings)
    lines += [f"Rejected after checking: {rejected}", ""]

    warnings = _tool_warnings(leads_data)
    if warnings:
        lines += ["## Tool & scanner warnings", ""]
        lines += [f"- {w}" for w in warnings]
        lines.append("")

    lines += ["## Not covered", ""]
    lines += [f"- {one_line(x)}" for x in g] or ["- All units reviewed."]
    for ig in ledger.get("ignore_files", []):
        note = f"target ignore/config file: {one_line(ig)} (may silence external scanners)"
        if not any(ig in w for w in warnings):
            lines.append(f"- {note}")
    lines += [f"- excluded: {one_line(s['path'])} ({one_line(s['reason'])})" for s in ledger["skipped"]]
    lines += [
        "",
        "No report proves code is secure or immune to all cyber attacks. "
        "This report covers only what is listed as reviewed.",
    ]
    return "\n".join(lines) + "\n"


def sarif(findings):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "deep-security-audit"}},
            "results": [
                {
                    "ruleId": str(f["id"]),
                    "level": level[f["severity"]],
                    "message": {"text": redact_text(str(f["title"]))},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file"])},
                            "region": {"startLine": f["line"]},
                        }
                    }],
                }
                for f in findings if f["status"] == "confirmed"
            ],
        }],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="audit-out")
    ap.add_argument("--fail-on", choices=SEV)
    a = ap.parse_args()
    out = Path(a.out).resolve()
    try:
        ledger = strict_json_read(out / "coverage.json")
        findings = strict_json_read(out / "findings.json")
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"cannot read audit files: {e}", file=sys.stderr)
        sys.exit(2)

    leads_data = None
    leads_path = out / "leads.json"
    if leads_path.is_file() and not leads_path.is_symlink():
        try:
            leads_data = strict_json_read(leads_path)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            print(f"warning: could not read leads.json: {e}", file=sys.stderr)

    pending, deferred = open_items(ledger, out)
    errors = check_findings(findings, Path(ledger["repo"]))
    if pending and any("CHANGED SINCE" in p for p in pending) and errors:
        print("INCOMPLETE:\n  " + "\n  ".join(pending), file=sys.stderr)
    if errors:
        print("INVALID:\n  " + "\n  ".join(errors), file=sys.stderr)
        sys.exit(2)

    (out / "REPORT.md").write_text(markdown(findings, ledger, pending, deferred, leads_data), encoding="utf-8")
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
