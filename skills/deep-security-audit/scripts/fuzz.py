#!/usr/bin/env python3
"""Scope-locked ffuf wrapper & safe JSON anomaly analyzer.

Prints the command by default; sends traffic only with --run.
scope.json: {"authorized_by": "name/ticket", "expires": "YYYY-MM-DD",
             "hosts": ["staging.example.test"], "max_rate": 10}
"""
import argparse
import datetime
import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from common import redact_text, strict_json_read

INTERESTING_KEYWORDS = (
    "admin", "api", "backup", "config", "debug", "dev", "staging",
    "git", "env", "sql", "db", "key", "secret", "internal", "private", "webhook",
)


def build(scope, url, wordlist, rate=None, out="ffuf.json", today=None):
    today = today or datetime.date.today()
    if not isinstance(scope, dict):
        raise ValueError("scope must be a JSON object")
    for k in ("authorized_by", "expires", "hosts"):
        if not scope.get(k):
            raise ValueError(f"scope is missing '{k}'")
    if not isinstance(scope["hosts"], list) or not all(isinstance(h, str) and h.strip() for h in scope["hosts"]):
        raise ValueError("scope 'hosts' must be a non-empty list of hostnames")
    hosts = []
    for h in scope["hosts"]:
        hl = h.strip().lower()
        if any(ch in hl for ch in ("*", "/", "?", "@", " ")):
            raise ValueError(f"invalid host entry in scope (exact hostname only): {h}")
        hosts.append(hl)
    if datetime.date.fromisoformat(str(scope["expires"])) < today:
        raise ValueError("authorization has expired")
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("URL must be http(s) with a host")
    if "FUZZ" in u.netloc or "@" in u.netloc:
        raise ValueError("the host part must be fixed")
    if u.hostname.lower() not in hosts:
        raise ValueError(f"host {u.hostname} is not in scope")
    if "FUZZ" not in u.path + "?" + u.query:
        raise ValueError("put FUZZ in the path or query")
    cap = scope.get("max_rate", 10)
    if not isinstance(cap, int) or isinstance(cap, bool) or not 1 <= cap <= 1000:
        raise ValueError("max_rate must be an integer between 1 and 1000")
    rate = cap if rate is None else rate
    if not isinstance(rate, int) or isinstance(rate, bool) or not 1 <= rate <= cap:
        raise ValueError(f"rate must be between 1 and {cap}")
    return [
        "ffuf", "-u", url, "-w", str(wordlist), "-rate", str(rate),
        "-t", str(min(rate, 10)), "-ac", "-noninteractive", "-maxtime", "600",
        "-sa", "-o", str(out), "-of", "json",
    ]


def _clean(v) -> str:
    return redact_text(" ".join(str(v).split()))[:200]


def analyze_results(data) -> dict:
    """Summarize ffuf JSON output safely with secret redaction (read-only)."""
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("ffuf results must contain a 'results' list")
    results = [r for r in data["results"] if isinstance(r, dict)]
    if not results:
        return {"total": 0, "status_counts": {}, "anomalies": [], "keyword_hits": []}
    statuses = Counter(int(r.get("status", 0)) for r in results)
    lengths = [int(r.get("length", 0)) for r in results]
    avg_len = sum(lengths) / len(lengths)
    anomalies = []
    keyword_hits = []
    for r in results:
        st = int(r.get("status", 0))
        ln = int(r.get("length", 0))
        url = _clean(r.get("url", ""))
        if st not in (404, 403) or (avg_len > 0 and abs(ln - avg_len) > avg_len * 0.5):
            anomalies.append({"status": st, "length": ln, "url": url})
        low = url.lower()
        if any(kw in low for kw in INTERESTING_KEYWORDS):
            keyword_hits.append({"status": st, "url": url})
    return {
        "total": len(results),
        "status_counts": dict(sorted(statuses.items())),
        "avg_length": round(avg_len, 1),
        "anomalies": anomalies[:20],
        "keyword_hits": keyword_hits[:20],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scope", help="path to scope.json")
    ap.add_argument("--url", help="target URL containing FUZZ in path or query")
    ap.add_argument("--wordlist", help="path to wordlist")
    ap.add_argument("--rate", type=int)
    ap.add_argument("--out", default="ffuf.json")
    ap.add_argument("--run", action="store_true", help="execute ffuf (requires --scope and installed ffuf)")
    ap.add_argument("--analyze", help="read-only redacted summary of an existing ffuf JSON output file")
    a = ap.parse_args()

    if a.analyze:
        try:
            summary = analyze_results(strict_json_read(Path(a.analyze)))
        except (ValueError, OSError) as e:
            sys.exit(f"refused: {e}")
        print(json.dumps(summary, indent=2))
        return

    if not (a.scope and a.url and a.wordlist):
        sys.exit("refused: --scope, --url, and --wordlist are required (or use --analyze)")
    try:
        scope = strict_json_read(Path(a.scope))
        cmd = build(scope, a.url, a.wordlist, a.rate, a.out)
        if not Path(a.wordlist).is_file():
            raise ValueError("wordlist not found")
    except (ValueError, OSError) as e:
        sys.exit(f"refused: {e}")
    print(json.dumps(cmd))
    if a.run:
        if not shutil.which("ffuf"):
            sys.exit("ffuf is not installed")
        sys.exit(subprocess.run(cmd).returncode)


if __name__ == "__main__":
    main()
