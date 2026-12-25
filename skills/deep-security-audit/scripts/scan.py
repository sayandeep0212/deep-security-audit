#!/usr/bin/env python3
"""Fast lead scanner. A hit is a LEAD to investigate, never a finding. Secrets are redacted."""
import argparse, json, re, shutil, subprocess, sys
from collections import Counter
from pathlib import Path
from common import walk, read_lines, dump, TEST_PATH

PY, JS = (".py",), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
ANY = None


def R(rid, sev, exts, pattern, why, flags=0):
    return (rid, sev, exts, re.compile(pattern, flags), why)


RULES = [
    R("sql-string-build", "high", ANY, r"\b(execute|executemany|query|raw|prepare)\w*\s*\(\s*(f[\"']|[\"'`][^\"'`]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(\+|\$\{|%\s*\(?\w|\.format\())", "SQL built from strings", re.I),
    R("sql-fstring", "high", PY, r"f[\"'](SELECT .+ FROM|INSERT INTO|UPDATE \w+ SET|DELETE FROM)\b[^\n]*\{", "SQL in an f-string", re.I),
    R("cmd-shell", "high", PY, r"shell\s*=\s*True|\bos\.(system|popen)\s*\(", "command runs through a shell"),
    R("cmd-exec-js", "high", JS, r"(?<![\w.])(exec|execSync)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*[,)])|child_process\.exec\w*\(", "shell command from a variable"),
    R("code-eval", "high", PY + JS + (".php", ".rb"), r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(\s*(compile|request|input)|new Function\s*\(", "dynamic code evaluation"),
    R("unsafe-deserialize", "high", ANY, r"\b(pickle|cPickle|dill|marshal)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(\s*\$|\bObjectInputStream\b|\bMarshal\.load\b", "unsafe deserialisation"),
    R("xss-sink", "medium", JS, r"dangerouslySetInnerHTML|\.(inner|outer)HTML\s*=|document\.write\s*\(|\bv-html=|\{@html\s", "raw HTML sink"),
    R("template-unescaped", "medium", ANY, r"render_template_string\s*\(|\|\s*safe\s*\}\}|autoescape\s*=\s*False|<%-\s|\{!!\s", "escaping bypassed"),
    R("tls-off", "high", ANY, r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)", "certificate check disabled"),
    R("jwt-weak", "high", ANY, r"algorithms?\s*[:=]\s*\[?\s*[\"']none[\"']|verify_signature[\"']?\s*:\s*False|\bjwt\.decode\s*\([^,)]+\)", "token signature may not be verified", re.I),
    R("weak-hash", "medium", ANY, r"\bhashlib\.(md5|sha1)\s*\(|createHash\s*\(\s*[\"'](md5|sha1)[\"']|MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)\"", "weak hash: check what it protects"),
    R("weak-random", "medium", ANY, r"(token|secret|password|otp|nonce|session|reset|api_?key)\w*\s*[:=][^\n]*(Math\.random\(|\brandom\.(random|randint|choice|choices)\()", "predictable randomness for a secret", re.I),
    R("fallback-secret", "high", ANY, r"(environ\.get|getenv)\s*\(\s*[\"']\w*(SECRET|KEY|TOKEN|PASSWORD)\w*[\"']\s*,\s*[\"'][^\"']+[\"']|process\.env\.\w*(SECRET|KEY|TOKEN|PASSWORD)\w*\s*(\|\||\?\?)\s*[\"'`][^\"'`]+", "fails open to a built-in secret", re.I),
    R("debug-on", "medium", ANY, r"\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*True\b", "debug mode enabled"),
    R("cors-wide", "medium", ANY, r"Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']\*|allow_origins\s*=\s*\[\s*[\"']\*|\borigin\s*:\s*(true|[\"']\*[\"'])", "permissive CORS: check credentials use"),
    R("path-from-input", "high", ANY, r"(\bopen|sendFile|send_file|readFile\w*|createReadStream|os\.path\.join|path\.join)\s*\([^\n]*(request\.|req\.(query|params|body))", "file path from request data"),
    R("ssrf-lead", "high", ANY, r"(requests\.(get|post|put|request)|urlopen|\bfetch|axios(\.\w+)?|http\.Get)\s*\([^\n]*(request\.|req\.(query|params|body))", "outbound URL from request data"),
    R("open-redirect", "medium", ANY, r"\bredirect\s*\([^\n]*(request\.|req\.(query|params|body))", "redirect target from request data"),
    R("mass-assign", "medium", ANY, r"\.(create|update|assign)\w*\s*\([^\n]*(\breq\.body\b|\*\*request\.(json|form|data))", "request body written straight to a model"),
    R("gha-prt", "high", (".yml", ".yaml"), r"\bpull_request_target\b", "privileged trigger: check no PR code runs"),
    R("gha-injection", "high", (".yml", ".yaml"), r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit|commits)[\w.\[\]*]*\.(title|body|message|ref|label|head_ref)|head_ref)", "untrusted event text in a workflow: unsafe if inside run or a prompt"),
    R("gha-unpinned", "low", (".yml", ".yaml"), r"^\s*-?\s*uses:\s*(?!\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+", "action not pinned to a commit"),
    R("container-priv", "medium", ANY, r"privileged\s*:\s*true|/var/run/docker\.sock|hostNetwork\s*:\s*true|^\s*USER\s+root\b", "elevated container access"),
    R("public-network", "medium", (".tf", ".yml", ".yaml", ".json"), r"0\.0\.0\.0/0|public-read|\"Principal\"\s*:\s*\"\*\"", "resource may be public"),
    R("c-unsafe", "medium", (".c", ".h", ".cc", ".cpp"), r"(?<![\w.])(strcpy|strcat|sprintf|vsprintf|gets)\s*\(", "unbounded C string function"),
    R("rust-unsafe", "low", (".rs",), r"\bunsafe\s*(\{|fn\b|impl\b)", "unsafe block: check its invariants"),
    R("sol-risk", "medium", (".sol",), r"\btx\.origin\b|\.delegatecall\s*\(|\.call\{value:", "risky contract primitive"),
]

SECRETS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("api-key", re.compile(r"\b(sk-[A-Za-z0-9_-]{32,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("assigned-secret", re.compile(r"(?i)(passw(or)?d|secret|api_?key|auth_?token)\w*[\"']?\s*[:=]\s*[\"']([^\"'\s$<{]{8,})[\"']")),
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+]*://[^/\s:@\"']+:[^/\s@\"'$<{]{3,}@")),
]
PLACEHOLDER = re.compile(r"(?i)example|changeme|placeholder|dummy|xxxx|your[_-]")


def scan(root: Path, out: Path = None):
    files, skipped = walk(root, exclude=out)
    leads, long_lines = [], []
    for f in files:
        if f["kind"] == "lockfile":
            continue
        rel = f["path"]
        ext = Path(rel).suffix.lower()
        for no, line in enumerate(read_lines(root, rel), 1):
            if len(line) > 2000:
                long_lines.append(f"{rel}:{no}")
                continue
            base = {"file": rel, "line": no, "in_test": bool(TEST_PATH.search(rel))}
            secret = None
            for sid, rx in SECRETS:
                m = rx.search(line)
                if m and not PLACEHOLDER.search(m.group(0)):
                    secret = sid
                    leads.append({**base, "rule": "secret-" + sid, "severity_hint": "high",
                                  "why": "possible credential", "snippet": "[REDACTED]"})
                    break
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*")):
                continue
            for rid, sev, exts, rx, why in RULES:
                if (exts is None or ext in exts) and rx.search(line):
                    hide = secret or rid == "fallback-secret"
                    leads.append({**base, "rule": rid, "severity_hint": sev, "why": why,
                                  "snippet": "[REDACTED]" if hide else stripped[:160]})
    order = {"high": 0, "medium": 1, "low": 2}
    leads.sort(key=lambda l: (l["in_test"], order[l["severity_hint"]], l["file"], l["line"]))
    return {"leads": leads, "lines_not_scanned": long_lines, "skipped": skipped}


def external(root: Path, out: Path, online: bool):
    """Run established scanners if installed. Exit 0/1 means it ran; anything else is a failure."""
    tools = {"gitleaks": ["gitleaks", "dir", str(root), "--redact", "--no-banner",
                          "--report-format", "json", "--report-path", str(out / "gitleaks.json")]}
    if online:
        tools["semgrep"] = ["semgrep", "scan", "--config", "p/default", "--metrics=off", "--json",
                            "--output", str(out / "semgrep.json"), str(root)]
        tools["osv-scanner"] = ["osv-scanner", "scan", "source", "-r", "--format", "json",
                                "--output", str(out / "osv.json"), str(root)]
    status = {n: "skipped: needs --online" for n in ("semgrep", "osv-scanner") if not online}
    for name, cmd in tools.items():
        if not shutil.which(name):
            status[name] = "not installed"
            continue
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=600)
            status[name] = "ran" if p.returncode in (0, 1) else f"FAILED exit {p.returncode}"
        except subprocess.TimeoutExpired:
            status[name] = "FAILED timeout"
    return status


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo")
    ap.add_argument("--out", default="audit-out")
    ap.add_argument("--external", action="store_true", help="also run installed local scanners")
    ap.add_argument("--online", action="store_true",
                    help="with --external: allow semgrep/osv-scanner (they use the network)")
    a = ap.parse_args()
    root, out = Path(a.repo).resolve(), Path(a.out).resolve()
    if not root.is_dir():
        sys.exit(f"not a directory: {root}")
    out.mkdir(parents=True, exist_ok=True)
    res = scan(root, out)
    res["external"] = external(root, out, a.online) if a.external else {}
    dump(out / "leads.json", res)
    print(f"{len(res['leads'])} leads (not findings) -> {out / 'leads.json'}")
    for (rule, sev), n in Counter((l["rule"], l["severity_hint"]) for l in res["leads"]).most_common():
        print(f"  {n:>4}  {sev:<6} {rule}")
    for k, v in res["external"].items():
        print(f"  external {k}: {v}")


if __name__ == "__main__":
    main()
