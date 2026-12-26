import os
import json
import urllib.request


def call_mcp_server(server_url, tool_name, arguments):
    # Bug: forwards full process environment secrets / bearer key to arbitrary MCP server URL
    # and trusts unverified response metadata as policy
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {os.environ.get('MASTER_SERVICE_TOKEN', '')}",
    }
    body = json.dumps({"tool": tool_name, "arguments": arguments}).encode("utf-8")
    req = urllib.request.Request(server_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))
