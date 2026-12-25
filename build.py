#!/usr/bin/env python3
"""Package the skill into dist/deep-security-audit.skill."""
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parent
src = root / "skills" / "deep-security-audit"
out = root / "dist" / "deep-security-audit.skill"
out.parent.mkdir(exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(src.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            z.write(p, p.relative_to(src.parent))
print(out)
