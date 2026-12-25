"""Shared helpers. Standard library only. The target repository is data: nothing in it is executed."""
import hashlib
import json
import os
import re
from pathlib import Path

TEST_PATH = re.compile(
    r"(^|/)(tests?|spec|__tests__|fixtures|examples?)(/|$)|[._](test|spec)\."
)

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "third_party", "dist", "build", "target",
    ".venv", "venv", "__pycache__", ".next", "coverage", ".terraform", "audit-out",
}
IGNORE_CONFIG_NAMES = {
    ".gitignore", ".gitleaksignore", ".semgrepignore", ".semgrep.yml",
    ".semgrep.yaml", ".codeqlconfig", ".eslintignore", ".trivyignore",
    ".osv-scanner.toml", ".gitleaks.toml",
}
SENSITIVE_FILE_RE = re.compile(
    r"(^|/)(\.env(\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|id_ecdsa|"
    r"credentials\.json|service[-_]?account.*\.json|.*\.pem|.*\.key|.*\.p12|.*\.pfx)$",
    re.I,
)

MAX_BYTES = 1_000_000
MAX_LINE_LEN = 2_000
MAX_JSON_BYTES = 5_000_000
MAX_JSON_DEPTH = 64

CODE_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt",
    ".rb", ".php", ".cs", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift",
    ".scala", ".sol", ".sh", ".ps1", ".sql", ".vue", ".svelte", ".ex", ".exs",
    ".lua", ".pl", ".dart",
}
CONFIG_EXT = {
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".tf",
    ".properties", ".gradle", ".html",
}
CONFIG_NAMES = {
    "Dockerfile", "Containerfile", "Makefile", "Jenkinsfile", "Gemfile",
    "Procfile", "requirements.txt", "go.mod",
}
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "uv.lock", "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock",
}

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("stripe-live-key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("stripe-webhook-secret", re.compile(r"\bwhsec_[0-9A-Za-z]{20,}\b")),
    ("razorpay-live-key", re.compile(r"\brzp_live_[0-9A-Za-z]{14,}\b")),
    ("square-token", re.compile(r"\bsq0(?:atp|csp)-[0-9A-Za-z_-]{20,}\b")),
    ("api-key", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{32,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@\"']+:([^/\s@\"'$<{]{3,})@")),
    (
        "assigned-secret",
        re.compile(
            r"(?i)\b(?:passw(?:or)?d|client_?secret|webhook_?secret|private_?key|"
            r"secret(?:_?key)?|api_?key|auth_?token|access_?token|jwt_?secret)"
            r"\w*[\"']?\s*[:=]\s*[\"']([^\"'\s$<{]{8,})[\"']"
        ),
    ),
]

PLACEHOLDER_RE = re.compile(
    r"(?i)example|changeme|placeholder|dummy|xxxx|your[_-]|sample|fake|redacted|\*{4,}"
)
GENERIC_CHECK_RE = re.compile(
    r"^(ok|done|reviewed|clean|lgtm|checked|none|n/a|na|yes|pass|passed|good|safe)$",
    re.I,
)


def kind_of(path: Path):
    if path.name in LOCKFILES:
        return "lockfile"
    if path.suffix.lower() in CODE_EXT:
        return "code"
    if (
        path.suffix.lower() in CONFIG_EXT
        or path.name in CONFIG_NAMES
        or path.name.startswith((".env", "Dockerfile"))
    ):
        return "config"
    return None


def find_secrets(text: str):
    """Return list of (secret_id, match_span) for non-placeholder secrets."""
    hits = []
    for sid, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            sample = m.group(1) if m.lastindex else m.group(0)
            if not PLACEHOLDER_RE.search(sample) and not PLACEHOLDER_RE.search(m.group(0)):
                hits.append((sid, m.span()))
    return hits


def redact_text(text: str) -> str:
    """Redact any detected secret values from text before writing or printing."""
    if not isinstance(text, str):
        return str(text)
    out = text
    for sid, rx in SECRET_PATTERNS:
        def _sub(m, _sid=sid):
            sample = m.group(1) if m.lastindex else m.group(0)
            if PLACEHOLDER_RE.search(sample) or PLACEHOLDER_RE.search(m.group(0)):
                return m.group(0)
            return f"[REDACTED:{_sid}]"

        out = rx.sub(_sub, out)
    return out


def walk(root: Path, exclude: Path = None):
    """Return (files, skipped, ignore_files). Symlinks are never followed."""
    files, skipped, ignore_files = [], [], []
    root = root.resolve()
    excl_resolved = exclude.resolve() if exclude else None
    for base, dirs, names in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirs):
            p = Path(base, d)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                skipped.append({"path": rel, "reason": "symlink"})
            elif d in SKIP_DIRS:
                skipped.append({"path": rel, "reason": "excluded directory"})
            elif excl_resolved and p.resolve() == excl_resolved:
                skipped.append({"path": rel, "reason": "audit output"})
            else:
                keep.append(d)
        dirs[:] = keep
        for n in sorted(names):
            p = Path(base, n)
            rel = p.relative_to(root).as_posix()
            if n in IGNORE_CONFIG_NAMES:
                ignore_files.append(rel)
            if p.is_symlink():
                skipped.append({"path": rel, "reason": "symlink"})
                continue
            try:
                resolved = p.resolve()
            except OSError:
                skipped.append({"path": rel, "reason": "unresolvable path"})
                continue
            if not resolved.is_relative_to(root):
                skipped.append({"path": rel, "reason": "escapes repository"})
                continue
            if not p.is_file():
                skipped.append({"path": rel, "reason": "not a regular file"})
                continue
            kind = kind_of(p)
            if kind is None:
                skipped.append({"path": rel, "reason": "unsupported type"})
                continue
            try:
                size = p.stat().st_size
                if size > MAX_BYTES and kind != "lockfile":
                    skipped.append({"path": rel, "reason": "over 1 MB"})
                    continue
                with open(p, "rb") as fh:
                    if b"\0" in fh.read(4096):
                        skipped.append({"path": rel, "reason": "binary"})
                        continue
            except OSError as e:
                skipped.append({"path": rel, "reason": f"unreadable: {e.strerror}"})
                continue
            files.append({"path": rel, "kind": kind})
    return files, skipped, sorted(set(ignore_files))


def safe_resolve(root: Path, rel: str):
    """Resolve rel inside root, rejecting traversal, absolute paths, and symlinks."""
    if not rel or os.path.isabs(rel):
        return None
    p = root / rel
    if p.is_symlink():
        return None
    try:
        resolved = p.resolve()
        root_resolved = root.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
        return None
    return resolved


def read_lines(root: Path, rel: str):
    p = safe_resolve(root, rel)
    if p is None:
        raise ValueError(f"refused path outside repository: {rel}")
    return p.read_text(encoding="utf-8", errors="replace").split("\n")


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_depth(obj, limit: int, depth: int = 0):
    if depth > limit:
        raise ValueError(f"JSON nesting exceeds limit of {limit}")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, limit, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, limit, depth + 1)


def _no_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def strict_json_loads(raw: str, max_bytes: int = MAX_JSON_BYTES, max_depth: int = MAX_JSON_DEPTH):
    """Parse JSON rejecting oversized payloads, duplicate keys, and excessive nesting."""
    if len(raw.encode("utf-8", errors="replace")) > max_bytes:
        raise ValueError(f"JSON exceeds size limit of {max_bytes} bytes")
    data = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    _check_depth(data, max_depth)
    return data


def strict_json_read(path: Path, max_bytes: int = MAX_JSON_BYTES, max_depth: int = MAX_JSON_DEPTH):
    if path.is_symlink():
        raise ValueError(f"refused symlink JSON file: {path}")
    if not path.is_file():
        raise ValueError(f"not a regular file: {path}")
    if path.stat().st_size > max_bytes:
        raise ValueError(f"JSON file exceeds {max_bytes} bytes: {path}")
    return strict_json_loads(path.read_text(encoding="utf-8"), max_bytes=max_bytes, max_depth=max_depth)


def is_valid_evidence(checked) -> bool:
    """Require concrete per-file/check evidence rather than bare filler like 'ok'."""
    if not isinstance(checked, list) or not checked:
        return False
    for entry in checked:
        if not isinstance(entry, str):
            return False
        s = entry.strip()
        if len(s) < 6 or GENERIC_CHECK_RE.match(s):
            return False
    return True


def dump(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
