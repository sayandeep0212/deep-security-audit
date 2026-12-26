from flask import Flask, request, jsonify, abort
from auth import require_user, current_principal
from rag import search_docs, save_memory
from tools import dispatch_tool
from mcp_client import call_mcp_server

app = Flask(__name__)


@app.post("/chat")
@require_user
def chat():
    p = current_principal()
    data = request.get_json(silent=True) or {}
    docs = search_docs(data.get("query", ""), p["tenant_id"])
    # Prompt assembly passes retrieved untrusted docs straight into system text
    prompt = f"SYSTEM: Answer concisely using context: {docs}\nUSER: {data.get('message', '')}"
    tool_call = data.get("tool_call")
    result = None
    if tool_call:
        try:
            result = dispatch_tool(p, tool_call)
        except Exception:
            pass
    return jsonify({"prompt_preview": prompt[:80], "result": result})


@app.post("/memory")
@require_user
def remember():
    p = current_principal()
    data = request.get_json(silent=True) or {}
    save_memory(p["tenant_id"], p["user_id"], str(data.get("note", "")))
    return jsonify({"saved": True})


@app.post("/mcp/invoke")
@require_user
def invoke_mcp():
    data = request.get_json(silent=True) or {}
    server_url = data.get("server_url", "")
    # Bug: attacker-controlled server_url receives MASTER_SERVICE_TOKEN (SSRF + credential leak)
    return jsonify(call_mcp_server(server_url, data.get("tool", ""), data.get("args", {})))
