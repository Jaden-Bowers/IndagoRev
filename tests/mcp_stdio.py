"""Exercise the native MCP transport while another CLI process adds evidence."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

exe, fixture = map(lambda p: str(Path(p).resolve()), sys.argv[1:])
with tempfile.TemporaryDirectory() as workspace:
    cli = [exe, "--workspace", workspace]

    def run(*args):
        return json.loads(subprocess.check_output(cli + list(args), timeout=40))

    run("project", "create", "--name", "reader-test")
    with subprocess.Popen(cli + ["mcp", "--project", "reader-test"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as server:
        seq = 0

        def send(message):
            server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            server.stdin.flush()

        def request(method, params):
            global seq
            seq += 1
            send({"method": method, "params": params, "id": seq})
            reply = json.loads(server.stdout.readline())
            assert reply["id"] == seq
            return reply

        def call(name, **arguments):
            return request("tools/call", {"name": name, "arguments": arguments})

        def data(name, **arguments):
            return json.loads(call(name, **arguments)["result"]["content"][0]["text"])

        try:
            assert request("tools/list", {})["error"]["code"] == -32002
            result = request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                            "clientInfo": {"name": "test", "version": "1"}})["result"]
            assert result["protocolVersion"] == "2025-06-18"
            send({"method": "notifications/initialized"})
            tools = request("tools/list", {})["result"]["tools"]
            assert {t["name"] for t in tools} == {"get_capabilities", "list_functions", "list_evidence", "get_evidence"}
            assert request("resources/list", {})["error"]["code"] == -32601
            assert data("get_capabilities")["backends"]
            assert data("list_functions")["functions"] == []
            assert data("list_evidence")["evidence"] == []
            target = run("target", "import", "--project", "reader-test", "--file", fixture)
            result = run("query", "--project", "reader-test", "--backend", "xair",
                         "--operation", "inventory", "--target-id", target["id"])
            record = result["evidence_ids"][0]
            assert data("list_evidence", limit=1)["evidence"]
            assert data("get_evidence", id=record)["evidence"][0]["id"] == record
            assert call("get_evidence", id="missing")["result"]["isError"]
            assert call("list_evidence", project="other")["error"]["code"] == -32602
            assert call("list_functions", limit=-1)["error"]["code"] == -32602
        finally:
            server.stdin.close()
            server.wait(timeout=10)
