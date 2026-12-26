#!/usr/bin/env python3
"""Stage isolated copies of eval projects (without answers/) for agent evaluation."""
import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECTS = {
    "python-invoices": ROOT / "python-invoices",
    "node-shop": ROOT / "node-shop",
    "go-webhook": ROOT / "go-webhook",
    "unseen-payments-node": ROOT / "unseen" / "payments-node",
    "unseen-ai-agent-py": ROOT / "unseen" / "ai-agent-py",
    "large-saas-billing-py": ROOT / "large" / "saas-billing-py",
    "large-market-api-node": ROOT / "large" / "market-api-node",
    "large-agent-hub-py": ROOT / "large" / "agent-hub-py",
}


def stage(dest: Path):
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for name, src in PROJECTS.items():
        shutil.copytree(src, dest / name)
        print(f"staged {name} -> {dest / name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dest", required=True, help="empty scratch directory outside this repo")
    a = ap.parse_args()
    dest = Path(a.dest).resolve()
    if dest.is_relative_to(ROOT.parent):
        sys.exit("refused: stage eval copies outside this repository")
    stage(dest)


if __name__ == "__main__":
    main()
