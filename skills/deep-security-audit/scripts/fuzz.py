#!/usr/bin/env python3
"""Scope-locked ffuf wrapper. Prints the command; sends traffic only with --run.

scope.json: {"authorized_by": "name/ticket", "expires": "YYYY-MM-DD",
             "hosts": ["staging.example.test"], "max_rate": 10}
"""
import argparse, datetime, json, shutil, subprocess, sys
from pathlib import Path
from urllib.parse import urlsplit


def build(scope, url, wordlist, rate=None, out="ffuf.json", today=None):
    today = today or datetime.date.today()
    for k in ("authorized_by", "expires", "hosts"):
        if not scope.get(k):
            raise ValueError(f"scope is missing '{k}'")
    if datetime.date.fromisoformat(scope["expires"]) < today:
        raise ValueError("authorization has expired")
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("URL must be http(s) with a host")
    if "FUZZ" in u.netloc or "@" in u.netloc:
        raise ValueError("the host part must be fixed")
    if u.hostname not in [h.lower() for h in scope["hosts"]]:
        raise ValueError(f"host {u.hostname} is not in scope")
    if "FUZZ" not in u.path + "?" + u.query:
        raise ValueError("put FUZZ in the path or query")
    cap = int(scope.get("max_rate", 10))
    rate = cap if rate is None else rate
    if not 1 <= rate <= cap:
        raise ValueError(f"rate must be between 1 and {cap}")
    return ["ffuf", "-u", url, "-w", str(wordlist), "-rate", str(rate), "-t", str(min(rate, 10)),
            "-ac", "-noninteractive", "-maxtime", "600", "-sa", "-o", str(out), "-of", "json"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--wordlist", required=True)
    ap.add_argument("--rate", type=int)
    ap.add_argument("--out", default="ffuf.json")
    ap.add_argument("--run", action="store_true")
    a = ap.parse_args()
    try:
        cmd = build(json.loads(Path(a.scope).read_text()), a.url, a.wordlist, a.rate, a.out)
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
