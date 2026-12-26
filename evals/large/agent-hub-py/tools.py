import subprocess
import sqlite3
import torch
from config import MODEL_PATH


def load_classifier():
    # Bug: unsafe torch.load without weights_only=True
    return torch.load(MODEL_PATH)


def dispatch_tool(principal, tool_call):
    name = tool_call.get("name")
    args = tool_call.get("args") or {}

    if name == "export_csv":
        target = args.get("path", "")
        # Bug: OS command injection via shell=True from tool argument
        return subprocess.check_output(f"cat {target}", shell=True, text=True)

    if name == "run_query":
        sql = args.get("sql", "")
        # Bug: raw arbitrary SQL executed with service DB handle, no tenant/role check
        conn = sqlite3.connect("rag.db")
        try:
            return conn.execute(sql).fetchall()
        finally:
            conn.close()

    if name == "summarize":
        return {"summary": str(args.get("text", ""))[:120]}

    raise ValueError("unknown tool")
