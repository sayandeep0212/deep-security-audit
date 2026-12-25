"""Shared helpers. Standard library only. The target repository is data: nothing in it is executed."""
import hashlib, json, os, re
from pathlib import Path

TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures|examples?)(/|$)|[._](test|spec)\.")

SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", "dist", "build", "target",
             ".venv", "venv", "__pycache__", ".next", "coverage", ".terraform", "audit-out"}
MAX_BYTES = 1_000_000
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb",
            ".php", ".cs", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift", ".scala", ".sol",
            ".sh", ".ps1", ".sql", ".vue", ".svelte", ".ex", ".exs", ".lua", ".pl", ".dart"}
CONFIG_EXT = {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".tf",
              ".properties", ".gradle", ".html"}
CONFIG_NAMES = {"Dockerfile", "Containerfile", "Makefile", "Jenkinsfile", "Gemfile", "Procfile",
                "requirements.txt", "go.mod"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock"}


def kind_of(path: Path):
    if path.name in LOCKFILES:
        return "lockfile"
    if path.suffix.lower() in CODE_EXT:
        return "code"
    if (path.suffix.lower() in CONFIG_EXT or path.name in CONFIG_NAMES
            or path.name.startswith((".env", "Dockerfile"))):
        return "config"
    return None


def walk(root: Path, exclude: Path = None):
    """Return (files, skipped). Every omission is recorded; symlinks are never followed."""
    files, skipped = [], []
    root = root.resolve()
    for base, dirs, names in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirs):
            p = Path(base, d)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                skipped.append({"path": rel, "reason": "symlink"})
            elif d in SKIP_DIRS:
                skipped.append({"path": rel, "reason": "excluded directory"})
            elif exclude and p.resolve() == exclude.resolve():
                skipped.append({"path": rel, "reason": "audit output"})
            else:
                keep.append(d)
        dirs[:] = keep
        for n in sorted(names):
            p = Path(base, n)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                skipped.append({"path": rel, "reason": "symlink"})
                continue
            if not p.is_file():
                skipped.append({"path": rel, "reason": "not a regular file"})
                continue
            kind = kind_of(p)
            if kind is None:
                skipped.append({"path": rel, "reason": "unsupported type"})
                continue
            try:
                if p.stat().st_size > MAX_BYTES and kind != "lockfile":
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
    return files, skipped


def read_lines(root: Path, rel: str):
    return (root / rel).read_text(encoding="utf-8", errors="replace").split("\n")


def digest(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dump(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
