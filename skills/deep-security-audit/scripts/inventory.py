#!/usr/bin/env python3
"""Map a repository into review units and write coverage.json (the ledger of what must be read)."""
import argparse, re, sys
from collections import defaultdict
from pathlib import Path
from common import walk, read_lines, dump, digest, TEST_PATH

ENTRY = re.compile(
    r"@(app|router|bp|blueprint)\.(route|get|post|put|patch|delete|websocket)\b|"
    r"\b(app|router|server|fastify)\.(get|post|put|patch|delete|all|use)\s*\(|"
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b|\bHandleFunc\s*\(|"
    r"\bexport\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
    r"\blambda_handler\b|\bRoute::(get|post|put|patch|delete)\b|['\"]use server['\"]|"
    r"__name__\s*==\s*['\"]__main__['\"]|\bfunc\s+main\s*\(|\b(external|public)\s+payable\b")

RISK = [(5, r"auth|login|passw|session|token|oauth|jwt|permission|acl|rbac"),
        (5, r"admin|payment|billing|checkout|wallet|invoice"),
        (4, r"upload|download|webhook|deserial|pickle|exec|subprocess|crypt|secret"),
        (3, r"api|route|controller|handler|query|sql|proxy|fetch|redirect|template"),
        (4, r"\.github/workflows|dockerfile|\.tf$|k8s|deploy")]

MAX_FILES, MAX_LINES = 12, 2500


def score(path, entries, text):
    s = sum(w for w, rx in RISK if re.search(rx, path, re.I))
    s += min(entries, 5) * 2
    s += sum(1 for _, rx in RISK[:3] if re.search(rx, text, re.I))
    return s


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo")
    ap.add_argument("--out", default="audit-out")
    ap.add_argument("--force", action="store_true", help="overwrite an existing coverage.json")
    a = ap.parse_args()
    root, out = Path(a.repo).resolve(), Path(a.out).resolve()
    if not root.is_dir():
        sys.exit(f"not a directory: {root}")
    if (out / "coverage.json").exists() and not a.force:
        sys.exit("coverage.json exists. Resume from it, or pass --force to start over.")
    files, skipped = walk(root, exclude=out)
    groups = defaultdict(list)
    for f in files:
        if f["kind"] == "lockfile":
            continue
        lines = read_lines(root, f["path"])
        text = "\n".join(lines)
        f["lines"] = len(lines)
        f["entry_points"] = [i for i, l in enumerate(lines, 1) if len(l) < 2000 and ENTRY.search(l)]
        f["score"] = score(f["path"], len(f["entry_points"]), text if f["kind"] == "code" else "")
        if TEST_PATH.search(f["path"]) or re.search(r"(^|/)bench(marks)?/", f["path"]):
            f["score"] //= 3
        groups[str(Path(f["path"]).parent)].append(f)
    units = []
    for d in sorted(groups):
        batch, n = [], 0
        for f in groups[d]:
            if batch and (len(batch) >= MAX_FILES or n + f["lines"] > MAX_LINES):
                units.append(batch)
                batch, n = [], 0
            batch.append(f)
            n += f["lines"]
        units.append(batch)
    units.sort(key=lambda u: (-max(f["score"] for f in u), u[0]["path"]))
    ledger = {
        "repo": str(root),
        "units": [{"id": f"U{i:03}", "priority": max(f["score"] for f in u),
                   "files": [f["path"] for f in u],
                   "hashes": {f["path"]: digest(root / f["path"]) for f in u},
                   "entry_points": [f"{f['path']}:{n}" for f in u for n in f["entry_points"]],
                   "status": "pending", "checked": [], "note": ""}
                  for i, u in enumerate(units, 1)],
        "lockfiles": [f["path"] for f in files if f["kind"] == "lockfile"],
        "skipped": skipped,
    }
    dump(out / "coverage.json", ledger)
    total = sum(f.get("lines", 0) for f in files)
    print(f"{len(files)} files, {total} lines, {len(ledger['units'])} units, "
          f"{len(skipped)} skipped -> {out / 'coverage.json'}")
    for u in ledger["units"][:8]:
        print(f"  {u['id']} priority={u['priority']:>2} {u['files'][0]} (+{len(u['files']) - 1})")


if __name__ == "__main__":
    main()
