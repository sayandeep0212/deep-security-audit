import os
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)


def load_doc_for_prompt(doc_id):
    # Safe lookalike: parameterized query would be used in real DB; stubbed list here.
    return f"Document {doc_id}"


def run_tool_from_llm(tool_call):
    if tool_call["name"] == "export_report":
        report_name = tool_call["args"]["filename"]
        return subprocess.check_output(f"cat /reports/{report_name}", shell=True, text=True)
    if tool_call["name"] == "delete_user":
        # Missing requester authorization check & approval binding
        target_id = tool_call["args"]["user_id"]
        return {"deleted": target_id}
    return None


@app.post("/assistant")
def assistant():
    # Unauthenticated route passes user & retrieved text straight to simulated tool dispatcher
    user_msg = request.json.get("message", "")
    doc = load_doc_for_prompt(request.json.get("doc_id", ""))
    _prompt = f"System: be helpful. Doc: {doc}. User: {user_msg}"
    tool_call = request.json.get("tool_call")
    if tool_call:
        try:
            return jsonify({"result": run_tool_from_llm(tool_call)})
        except Exception:
            pass
    return jsonify({"ok": True})
