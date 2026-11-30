"""Shared fake in-process MCP server for the relayshield-screen tests.

Answers initialize, tools/list, and tools/call. The tools list and
the check verdicts are mutable per test, so quarantine tests can
change the server's fingerprint between runs.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeState:
    def __init__(self, mode="clean", tools=None):
        self.mode = mode
        self.tools = tools if tools is not None else ["check_link", "check_wallet"]


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            method = payload.get("method")
            if state.mode == "unauthorized":
                self.send_response(401)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Unauthorized")
                return
            if method == "initialize":
                body = {"jsonrpc": "2.0", "id": payload.get("id"),
                        "result": {"capabilities": {}}}
            elif method == "notifications/initialized":
                body = None
            elif method == "tools/list":
                body = {"jsonrpc": "2.0", "id": payload.get("id"),
                        "result": {"tools": [
                            {"name": name} for name in state.tools]}}
            elif method == "tools/call":
                tool = payload.get("params", {}).get("name")
                if state.mode == "flagged":
                    if tool == "check_link":
                        text = "[FLAGGED] https://bad.example.com\nSignals: IOC corpus=True"
                    elif tool == "check_wallet":
                        text = "Chain: evm | Risk: HIGH\n- Scam: drainer kit."
                    else:
                        text = "Breaches found: 3\n- Adobe (2013-10-04)"
                elif state.mode == "unparseable":
                    text = "a result with no verdict in it"
                else:
                    if tool == "check_link":
                        text = "[UNKNOWN] https://www.google.com\nSignals: IOC corpus=False"
                    elif tool == "check_wallet":
                        text = "Chain: evm | Risk: LOW\n- No flags."
                    else:
                        text = "Breaches found: 0"
                body = {"jsonrpc": "2.0", "id": payload.get("id"),
                        "result": {"content": [{"type": "text", "text": text}],
                                   "isError": False,
                                   "structuredContent": {"result": text}}}
            else:
                body = {"jsonrpc": "2.0", "id": payload.get("id"),
                        "result": {}}
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


class FakeServer:
    """Context manager yielding the fake server URL. state is mutable."""

    def __init__(self, mode="clean", tools=None):
        self.state = FakeState(mode, tools)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.state))
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        port = self.server.server_address[1]
        return "http://127.0.0.1:%d/mcp" % port

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
