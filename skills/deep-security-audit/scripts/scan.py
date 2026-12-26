#!/usr/bin/env python3
"""Fast lead scanner with Python AST checks, payment/AI rules, staged/history secret checks.

A hit is a LEAD to investigate, never a confirmed finding. Secrets are always redacted.
"""
import argparse
import ast
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

from common import (
    MAX_LINE_LEN,
    PLACEHOLDER_RE,
    SENSITIVE_FILE_RE,
    TEST_PATH,
    dump,
    find_secrets,
    read_lines,
    redact_text,
    safe_resolve,
    walk,
)

PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
ANY = None

AUTH_DECORATOR_RE = re.compile(
    r"(login_required|auth_required|require_auth|jwt_required|permission_required|"
    r"admin_required|requires_role|authenticated|require_permission|authorize)",
    re.I,
)
ROUTE_DECORATOR_RE = re.compile(r"\.(route|get|post|put|patch|delete|websocket)$")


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
    # Payments & gateways
    R("payment-client-amount", "high", ANY, r"\b(charge|payment|checkout|invoice|order|refund|transfer)\w*\s*\([^\n]*\b(req\.body|request\.(json|form|args|data))\b[^\n]*(price|amount|total|discount|currency|qty)", "payment amount/price may come from client", re.I),
    R("payment-float-money", "medium", ANY, r"\b(price|amount|total|balance|refund|charge|subtotal)\w*\s*[:=]\s*parseFloat\s*\(|\bfloat\s*\([^\n]*(price|amount|total|balance|refund)", "floating-point arithmetic on money", re.I),
    R("payment-card-log", "high", ANY, r"\b(console\.log|logger\.\w+|logging\.\w+|print)\s*\([^\n]*\b(card_?number|cvv|cvc|pan|track_?data|exp_?month|expiry)\b", "possible payment card data in logs", re.I),
    R("payment-webhook-no-sig-hint", "medium", ANY, r"(stripe|razorpay|paypal|adyen|square).{0,40}webhook|@(app|router)\.post\([\"'][^\"']*webhook", "webhook handler: verify raw-body signature & replay check", re.I),
    # AI / LLM / Agent / MCP
    R("ai-model-unsafe-load", "high", PY, r"\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)|trust_remote_code\s*=\s*True|allow_dangerous_deserialization\s*=\s*True", "unsafe ML model or chain load"),
    R("ai-agent-unsafe-flag", "high", ANY, r"--yolo\b|danger-full-access|Bash\(\*\)|allowed_non_write_users[\"']?\s*[:=]\s*[\"']?\*", "broad AI agent permission or disabled sandbox"),
    R("ai-silent-catch", "low", JS, r"catch\s*(\([^)]*\))?\s*\{\s*\}", "empty catch block: check if security check fails open"),
    # CI / Cloud / Containers
    R("gha-prt", "high", (".yml", ".yaml"), r"\bpull_request_target\b", "privileged trigger: check no PR code runs"),
    R("gha-injection", "high", (".yml", ".yaml"), r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit|commits)[\w.\[\]*]*\.(title|body|message|ref|label|head_ref)|head_ref)", "untrusted event text in a workflow: unsafe if inside run or a prompt"),
    R("gha-unpinned", "low", (".yml", ".yaml"), r"^\s*-?\s*uses:\s*(?!\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+", "action not pinned to a commit"),
    R("container-priv", "medium", ANY, r"privileged\s*:\s*true|/var/run/docker\.sock|hostNetwork\s*:\s*true|^\s*USER\s+root\b", "elevated container access"),
    R("public-network", "medium", (".tf", ".yml", ".yaml", ".json"), r"0\.0\.0\.0/0|public-read|\"Principal\"\s*:\s*\"\*\"", "resource may be public"),
    # Native / Smart contracts
    R("c-unsafe", "medium", (".c", ".h", ".cc", ".cpp"), r"(?<![\w.])(strcpy|strcat|sprintf|vsprintf|gets)\s*\(", "unbounded C string function"),
    R("rust-unsafe", "low", (".rs",), r"\bunsafe\s*(\{|fn\b|impl\b)", "unsafe block: check its invariants"),
    R("sol-risk", "medium", (".sol",), r"\btx\.origin\b|\.delegatecall\s*\(|\.call\{value:", "risky contract primitive"),
]


def _decorator_name(dec: ast.AST) -> str:
    if isinstance(dec, ast.Call):
        return _decorator_name(dec.func)
    if isinstance(dec, ast.Attribute):
        return f"{_decorator_name(dec.value)}.{dec.attr}"
    if isinstance(dec, ast.Name):
        return dec.id
    return ""


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def scan_python_ast(source: str, rel: str, in_test: bool):
    """Multi-line Python AST checks. Returns (leads, error_or_none). Never executes code."""
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as e:
        return [], f"{rel}:{e.lineno}: syntax error ({e.msg})"

    leads = []
    routes = []

    def add(line, rule, sev, why):
        leads.append({
            "file": rel,
            "line": int(line or 1),
            "in_test": in_test,
            "rule": rule,
            "severity_hint": sev,
            "why": why,
            "snippet": f"[ast:{rule}]",
            "engine": "python-ast",
        })

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = _decorator_name(node.func)
            # Multi-line SQL construction inside execute/executemany/raw/query
            if fn.split(".")[-1] in ("execute", "executemany", "raw") and node.args:
                if _is_dynamic_sql_arg(node.args[0]):
                    add(node.lineno, "ast-sql-dynamic", "high", "dynamic SQL passed to execute/raw (multi-line AST)")
            # Multi-line subprocess(..., shell=True)
            if fn.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        add(node.lineno, "ast-cmd-shell", "high", "subprocess called with shell=True (AST)")
            # Multi-line requests(..., verify=False)
            if fn.startswith("requests."):
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        add(node.lineno, "ast-tls-off", "high", "TLS verification disabled in requests call (AST)")
            # yaml.load without SafeLoader
            if fn == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute))
                    and "Safe" in _decorator_name(kw.value)
                    for kw in node.keywords
                )
                if not has_safe:
                    add(node.lineno, "ast-yaml-unsafe", "high", "yaml.load without SafeLoader (AST)")
        elif isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                add(node.lineno, "ast-silent-except", "medium", "swallowed exception (except: pass) — check fail-open")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = [_decorator_name(d) for d in node.decorator_list]
            if any(ROUTE_DECORATOR_RE.search(d) for d in decs):
                has_auth = any(AUTH_DECORATOR_RE.search(d) for d in decs)
                routes.append((node.lineno, node.name, has_auth))
            # Auth/verify function returning True on empty/missing input or inside except
            if re.search(r"(verify|check|validate|is_admin|authorize)", node.name, re.I):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.ExceptHandler):
                        if any(
                            isinstance(stmt, ast.Return)
                            and isinstance(stmt.value, ast.Constant)
                            and stmt.value.value is True
                            for stmt in sub.body
                        ):
                            add(sub.lineno, "ast-fail-open", "high", f"{node.name} returns True inside except block")

    # Sibling route auth comparison within the same module
    if any(has_auth for _, _, has_auth in routes):
        for lineno, name, has_auth in routes:
            if not has_auth and not re.search(r"^(health|ping|login|signin|signup|register|status|public)", name, re.I):
                add(lineno, "ast-missing-auth-sibling", "medium",
                    f"route '{name}' lacks an auth decorator that sibling routes in this file have")
    return leads, None


def scan(root: Path, out: Path = None):
    files, skipped, ignore_files = walk(root, exclude=out)
    leads, long_lines, ast_errors = [], [], []
    for f in files:
        if f["kind"] == "lockfile":
            continue
        rel = f["path"]
        ext = Path(rel).suffix.lower()
        in_test = bool(TEST_PATH.search(rel))
        lines = read_lines(root, rel)
        for no, line in enumerate(lines, 1):
            if len(line) > MAX_LINE_LEN:
                long_lines.append(f"{rel}:{no}")
                continue
            base = {"file": rel, "line": no, "in_test": in_test, "engine": "regex"}
            secret_hits = find_secrets(line)
            if secret_hits:
                sid = secret_hits[0][0]
                leads.append({
                    **base,
                    "rule": "secret-" + sid,
                    "severity_hint": "high",
                    "why": "possible hardcoded credential",
                    "snippet": f"[REDACTED:{sid}]",
                })
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*")):
                continue
            for rid, sev, exts, rx, why in RULES:
                if (exts is None or ext in exts) and rx.search(line):
                    hide = bool(secret_hits) or rid == "fallback-secret"
                    snippet = f"[REDACTED]" if hide else redact_text(stripped[:160])
                    leads.append({**base, "rule": rid, "severity_hint": sev, "why": why, "snippet": snippet})
        if ext == ".py":
            if safe_resolve(root, rel) is not None:
                ast_leads, err = scan_python_ast("\n".join(lines), rel, in_test)
                leads.extend(ast_leads)
                if err:
                    ast_errors.append(err)

    order = {"high": 0, "medium": 1, "low": 2}
    leads.sort(key=lambda l: (l["in_test"], order[l["severity_hint"]], l["file"], l["line"]))
    return {
        "leads": leads,
        "lines_not_scanned": long_lines,
        "ast_errors": ast_errors,
        "ignore_files": ignore_files,
        "skipped": skipped,
    }


def _scan_diff_text(diff_text: str, mode: str):
    """Scan unified git diff text for added secrets & sensitive filenames. Never prints raw secrets."""
    leads = []
    cur_commit = ""
    cur_file = ""
    cur_line = 0
    seen_files = set()
    for raw in diff_text.splitlines():
        if raw.startswith("commit "):
            cur_commit = raw.split()[1][:12]
            continue
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
            cur_line = 0
            if cur_file and SENSITIVE_FILE_RE.search(cur_file) and (cur_commit, cur_file) not in seen_files:
                seen_files.add((cur_commit, cur_file))
                leads.append({
                    "mode": mode,
                    "commit": cur_commit or "staged",
                    "file": cur_file,
                    "line": 0,
                    "rule": "sensitive-file-committed",
                    "severity_hint": "high",
                    "why": "sensitive key/env/credential file in commit or staged changes",
                    "snippet": "[REDACTED]",
                })
            continue
        if raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            cur_line = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            content = raw[1:]
            if len(content) <= MAX_LINE_LEN:
                for sid, _ in find_secrets(content):
                    leads.append({
                        "mode": mode,
                        "commit": cur_commit or "staged",
                        "file": cur_file,
                        "line": cur_line,
                        "rule": "secret-" + sid,
                        "severity_hint": "high",
                        "why": "possible leaked credential (rotate immediately if real)",
                        "snippet": f"[REDACTED:{sid}]",
                    })
                    break
            cur_line += 1
        elif not raw.startswith("-"):
            cur_line += 1
    return leads


def scan_staged(root: Path):
    """Pre-commit check on git staged changes (read-only, never prints secrets)."""
    try:
        p = subprocess.run(
            ["git", "-C", str(root), "diff", "--cached", "--unified=0", "--no-color"],
            capture_output=True, text=True, timeout=60, errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": f"FAILED: {e}", "leads": []}
    if p.returncode != 0:
        return {"status": f"FAILED exit {p.returncode}: {redact_text(p.stderr.strip()[:200])}", "leads": []}
    return {"status": "ran", "leads": _scan_diff_text(p.stdout, "staged")}


def scan_git_history(root: Path, max_commits: int = 50):
    """Scan recent git commits for leaked secrets (read-only, bounded, never prints secrets)."""
    if max_commits < 1 or max_commits > 1000:
        raise ValueError("max_commits must be between 1 and 1000")
    try:
        p = subprocess.run(
            ["git", "-C", str(root), "log", f"-n{max_commits}", "-p", "--unified=0", "--no-color"],
            capture_output=True, text=True, timeout=120, errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": f"FAILED: {e}", "leads": []}
    if p.returncode != 0:
        return {"status": f"FAILED exit {p.returncode}: {redact_text(p.stderr.strip()[:200])}", "leads": []}
    return {"status": "ran", "commits_requested": max_commits, "leads": _scan_diff_text(p.stdout, "history")}


def external(root: Path, out: Path, online: bool):
    """Run installed scanners honestly. Exit 0/1 means it ran; missing/failed is never clean."""
    tools = {
        "gitleaks": [
            "gitleaks", "dir", str(root), "--redact", "--no-banner",
            "--report-format", "json", "--report-path", str(out / "gitleaks.json"),
        ],
    }
    status = {}
    if online:
        tools["semgrep"] = [
            "semgrep", "scan", "--config", "p/default", "--metrics=off",
            "--no-git-ignore", "--json", "--output", str(out / "semgrep.json"), str(root),
        ]
        tools["osv-scanner"] = [
            "osv-scanner", "scan", "source", "-r", "--format", "json",
            "--output", str(out / "osv.json"), str(root),
        ]
    else:
        status["semgrep"] = "skipped: needs --online"
        status["osv-scanner"] = "skipped: needs --online"

    # Check CodeQL availability honestly (we do not auto-build target code).
    status["codeql"] = (
        "installed (manual database build required; target code is not executed automatically)"
        if shutil.which("codeql") else "not installed"
    )

    for name, cmd in tools.items():
        if not shutil.which(name):
            status[name] = "not installed"
            continue
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, errors="replace")
            combined = (p.stderr or "") + "\n" + (p.stdout or "")
            if p.returncode in (0, 1):
                status[name] = "ran"
            elif name == "osv-scanner" and p.returncode == 128 and "No package sources found" in combined:
                status[name] = "ran (no package sources/lockfiles found)"
            else:
                err_tail = redact_text(combined.strip()[-240:])
                status[name] = f"FAILED exit {p.returncode}: {err_tail}" if err_tail else f"FAILED exit {p.returncode}"
        except subprocess.TimeoutExpired:
            status[name] = "FAILED timeout"
        except OSError as e:
            status[name] = f"FAILED: {redact_text(str(e))}"
    return status


HOOK_TEMPLATE = """#!/bin/sh
# Optional pre-commit hook: blocks commits with suspected leaked secrets (redacted output).
# Install manually only if you want it: save to .git/hooks/pre-commit and chmod +x.
python3 "<path-to-skill>/scripts/scan.py" . --staged
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--out", default="audit-out")
    ap.add_argument("--external", action="store_true", help="also run installed local scanners")
    ap.add_argument("--online", action="store_true", help="with --external: allow semgrep/osv-scanner (network)")
    ap.add_argument("--staged", action="store_true", help="pre-commit check on git staged changes only")
    ap.add_argument("--git-history", type=int, metavar="N", help="also scan last N git commits for leaked secrets")
    ap.add_argument("--print-hook", action="store_true", help="print an optional pre-commit hook template and exit")
    a = ap.parse_args()

    if a.print_hook:
        print(HOOK_TEMPLATE.strip())
        return

    root = Path(a.repo).resolve()
    if not root.is_dir():
        sys.exit(f"not a directory: {root}")

    if a.staged:
        res = scan_staged(root)
        print(f"staged check: {res['status']}, {len(res['leads'])} potential leak(s)")
        for l in res["leads"]:
            print(f"  HIGH {l['rule']} {l['file']}:{l['line']} {l['snippet']}")
        if res["status"] != "ran":
            sys.exit(2)
        if res["leads"]:
            sys.exit(1)
        return

    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    res = scan(root, out)
    res["external"] = external(root, out, a.online) if a.external else {}
    if a.git_history is not None:
        try:
            res["git_history"] = scan_git_history(root, a.git_history)
        except ValueError as e:
            sys.exit(f"invalid --git-history: {e}")
    else:
        res["git_history"] = None

    dump(out / "leads.json", res)
    print(f"{len(res['leads'])} leads (not findings) -> {out / 'leads.json'}")
    for (rule, sev), n in Counter((l["rule"], l["severity_hint"]) for l in res["leads"]).most_common():
        print(f"  {n:>4}  {sev:<6} {rule}")
    if res["ignore_files"]:
        print("  WARNING target ignore/config files found (may silence external scanners): "
              + ", ".join(res["ignore_files"]))
    if res["ast_errors"]:
        print(f"  WARNING {len(res['ast_errors'])} Python file(s) had AST syntax errors (not AST-scanned)")
    if res["git_history"] is not None:
        gh = res["git_history"]
        print(f"  git-history ({gh['status']}): {len(gh['leads'])} potential leak(s)")
    for k, v in res["external"].items():
        print(f"  external {k}: {v}")


if __name__ == "__main__":
    main()
