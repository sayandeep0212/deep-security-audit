#!/usr/bin/env python3
"""Validate and package the skill into dist/deep-security-audit.skill."""
import re
import sys
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parent
src = root / "skills" / "deep-security-audit"
skill_md = src / "SKILL.md"


def validate():
    errors = []
    if not skill_md.is_file():
        return ["missing SKILL.md"]
    text = skill_md.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) >= 200:
        errors.append(f"SKILL.md must be under 200 lines (got {len(lines)})")
    if not text.startswith("---\n") or "name: deep-security-audit" not in text[:400]:
        errors.append("SKILL.md missing valid YAML frontmatter")
    # Ensure every referenced references/*.md exists
    for ref in sorted(set(re.findall(r"references/[a-z0-9-]+\.md", text))):
        if not (src / ref).is_file():
            errors.append(f"SKILL.md references missing file: {ref}")
    # Ensure scripts compile with stdlib only (syntax check, no execution)
    for py in sorted((src / "scripts").glob("*.py")):
        try:
            compile(py.read_text(encoding="utf-8"), str(py), "exec")
        except SyntaxError as e:
            errors.append(f"syntax error in {py.name}: {e}")
    # Ensure required metadata files exist inside the skill
    for req in ("LICENSE", "NOTICE.md"):
        if not (src / req).is_file():
            errors.append(f"missing {req} inside skill directory")
    return errors


def main():
    errors = validate()
    if errors:
        print("VALIDATION FAILED:\n  " + "\n  ".join(errors), file=sys.stderr)
        sys.exit(1)
    out = root / "dist" / "deep-security-audit.skill"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                z.write(p, p.relative_to(src.parent))
    print(f"VALID ({len(skill_md.read_text(encoding='utf-8').splitlines())} lines in SKILL.md) -> {out}")


if __name__ == "__main__":
    main()
