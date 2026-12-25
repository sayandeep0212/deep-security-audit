#!/usr/bin/env python3
"""Map a repository into review units and write coverage.json (supports --resume, --baseline, --budget)."""
import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

from common import (
    MAX_LINE_LEN,
    TEST_PATH,
    digest,
    dump,
    is_valid_evidence,
    read_lines,
    strict_json_read,
    walk,
)

ENTRY = re.compile(
    r"@(app|router|bp|blueprint)\.(route|get|post|put|patch|delete|websocket)\b|"
    r"\b(app|router|server|fastify)\.(get|post|put|patch|delete|all|use)\s*\(|"
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b|\bHandleFunc\s*\(|"
    r"\bexport\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
    r"\blambda_handler\b|\bRoute::(get|post|put|patch|delete)\b|['\"]use server['\"]|"
    r"__name__\s*==\s*['\"]__main__['\"]|\bfunc\s+main\s*\(|\b(external|public)\s+payable\b"
)

RISK = [
    (5, r"auth|login|passw|session|token|oauth|jwt|permission|acl|rbac"),
    (5, r"admin|payment|billing|checkout|wallet|invoice|stripe|razorpay|paypal|adyen|square|refund|ledger"),
    (5, r"openai|anthropic|llm|prompt|mcp|agent|tool_call|langchain"),
    (4, r"upload|download|webhook|deserial|pickle|exec|subprocess|crypt|secret"),
    (3, r"api|route|controller|handler|query|sql|proxy|fetch|redirect|template"),
    (4, r"\.github/workflows|dockerfile|\.tf$|k8s|deploy"),
]

MAX_FILES, MAX_LINES = 12, 2500


def score(path: str, entries: int, text: str) -> int:
    s = sum(w for w, rx in RISK if re.search(rx, path, re.I))
    s += min(entries, 5) * 2
    s += sum(1 for _, rx in RISK[:4] if re.search(rx, text, re.I))
    return s


def _load_prior_reviewed(prior_path: Path):
    """Map frozenset of (path, sha256) pairs from a prior coverage.json to its evidence."""
    data = strict_json_read(prior_path)
    if not isinstance(data, dict) or not isinstance(data.get("units"), list):
        raise ValueError("prior coverage file is missing a 'units' list")
    exact_files = {}
    for u in data["units"]:
        if u.get("status") != "reviewed" or not is_valid_evidence(u.get("checked")):
            continue
        hashes = u.get("hashes", {})
        if not isinstance(hashes, dict):
            continue
        for rel, h in hashes.items():
            exact_files[(rel, h)] = list(u["checked"])
    return exact_files


def build_units(root: Path, out: Path, resume_from: Path = None, baseline: Path = None, budget: int = None):
    files, skipped, ignore_files = walk(root, exclude=out)
    groups = defaultdict(list)
    for f in files:
        if f["kind"] == "lockfile":
            continue
        lines = read_lines(root, f["path"])
        text = "\n".join(lines)
        f["lines"] = len(lines)
        f["entry_points"] = [i for i, l in enumerate(lines, 1) if len(l) < MAX_LINE_LEN and ENTRY.search(l)]
        f["hash"] = digest(root / f["path"])
        f["score"] = score(f["path"], len(f["entry_points"]), text if f["kind"] == "code" else "")
        if TEST_PATH.search(f["path"]) or re.search(r"(^|/)bench(marks)?/", f["path"]):
            f["score"] //= 3
        groups[str(Path(f["path"]).parent)].append(f)

    batches = []
    for d in sorted(groups):
        batch, n = [], 0
        for f in groups[d]:
            if batch and (len(batch) >= MAX_FILES or n + f["lines"] > MAX_LINES):
                batches.append(batch)
                batch, n = [], 0
            batch.append(f)
            n += f["lines"]
        batches.append(batch)
    batches.sort(key=lambda u: (-max(f["score"] for f in u), u[0]["path"]))

    prior_reviewed = {}
    if baseline:
        prior_reviewed.update(_load_prior_reviewed(baseline))
    if resume_from:
        prior_reviewed.update(_load_prior_reviewed(resume_from))

    prior_deferred = {}
    if resume_from:
        old = strict_json_read(resume_from)
        for u in old.get("units", []):
            if u.get("status") == "deferred" and u.get("note"):
                key = frozenset(u.get("hashes", {}).items())
                prior_deferred[key] = u["note"]

    units = []
    carried_count = 0
    for i, u in enumerate(batches, 1):
        hashes = {f["path"]: f["hash"] for f in u}
        unit = {
            "id": f"U{i:03}",
            "priority": max(f["score"] for f in u),
            "files": [f["path"] for f in u],
            "hashes": hashes,
            "entry_points": [f"{f['path']}:{n}" for f in u for n in f["entry_points"]],
            "status": "pending",
            "checked": [],
            "note": "",
        }
        if prior_reviewed and all((p, h) in prior_reviewed for p, h in hashes.items()):
            evidence = []
            for p, h in hashes.items():
                for item in prior_reviewed[(p, h)]:
                    if item not in evidence:
                        evidence.append(item)
            unit["status"] = "reviewed"
            unit["checked"] = evidence
            unit["note"] = "carried from unchanged baseline/resume"
            carried_count += 1
        elif frozenset(hashes.items()) in prior_deferred:
            unit["status"] = "deferred"
            unit["note"] = prior_deferred[frozenset(hashes.items())]
        units.append(unit)

    deferred_by_budget = []
    if budget is not None:
        if budget < 0:
            raise ValueError("--budget must be >= 0")
        pending_used = 0
        for u in units:
            if u["status"] == "pending":
                if pending_used < budget:
                    pending_used += 1
                else:
                    u["status"] = "deferred"
                    u["note"] = f"budget_limit (exceeded budget of {budget} units)"
                    deferred_by_budget.append(u["id"])

    ledger = {
        "repo": str(root),
        "units": units,
        "lockfiles": [f["path"] for f in files if f["kind"] == "lockfile"],
        "ignore_files": ignore_files,
        "skipped": skipped,
        "meta": {
            "total_files": len(files),
            "total_lines": sum(f.get("lines", 0) for f in files),
            "carried_from_prior": carried_count,
            "budget": budget,
            "deferred_by_budget": deferred_by_budget,
        },
    }
    return ledger


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo")
    ap.add_argument("--out", default="audit-out")
    ap.add_argument("--force", action="store_true", help="overwrite an existing coverage.json")
    ap.add_argument("--resume", action="store_true", help="reuse unchanged reviewed/deferred units in --out/coverage.json")
    ap.add_argument("--baseline", help="prior coverage.json for incremental audit (skips unchanged reviewed files)")
    ap.add_argument("--budget", type=int, help="maximum pending units to review this run; remainder marked deferred")
    a = ap.parse_args()

    root, out = Path(a.repo).resolve(), Path(a.out).resolve()
    if not root.is_dir():
        sys.exit(f"not a directory: {root}")
    cov_path = out / "coverage.json"
    if cov_path.exists() and not (a.force or a.resume):
        sys.exit("coverage.json exists. Pass --resume to continue, or --force to start over.")
    try:
        resume_from = cov_path if (a.resume and cov_path.exists()) else None
        baseline_path = Path(a.baseline).resolve() if a.baseline else None
        ledger = build_units(root, out, resume_from=resume_from, baseline=baseline_path, budget=a.budget)
    except (OSError, ValueError) as e:
        sys.exit(f"inventory failed: {e}")

    dump(cov_path, ledger)
    m = ledger["meta"]
    print(
        f"{m['total_files']} files, {m['total_lines']} lines, {len(ledger['units'])} units, "
        f"{m['carried_from_prior']} carried, {len(ledger['skipped'])} skipped -> {cov_path}"
    )
    if ledger["ignore_files"]:
        print("  WARNING target ignore/config files present (may silence external scanners): "
              + ", ".join(ledger["ignore_files"]))
    if m["deferred_by_budget"]:
        print(f"  deferred by budget ({len(m['deferred_by_budget'])}): " + ", ".join(m["deferred_by_budget"]))
    for u in ledger["units"][:8]:
        extra = f" [{u['status']}]" if u["status"] != "pending" else ""
        print(f"  {u['id']} priority={u['priority']:>2} {u['files'][0]} (+{len(u['files']) - 1}){extra}")


if __name__ == "__main__":
    main()
