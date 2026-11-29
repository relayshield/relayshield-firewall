"""End-to-end CLI tests against a fake in-process MCP server.

Covers the exit-code contract: 0 for no flags, 1 for flagged,
2 when the check did not run (401, unreachable endpoint, unparseable
result). No network calls to the real endpoint.
"""

import io
import json
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from relayshield_screen.cli import main


def make_handler(mode):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            method = payload.get("method")
            if mode == "unauthorized":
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
            elif method == "tools/call":
                tool = payload.get("params", {}).get("name")
                if mode == "flagged":
                    if tool == "check_link":
                        text = "[FLAGGED] https://bad.example.com\nSignals: IOC corpus=True"
                    elif tool == "check_wallet":
                        text = "Chain: evm | Risk: HIGH\n- Scam: drainer kit."
                    else:
                        text = "Breaches found: 3\n- Adobe (2013-10-04)"
                elif mode == "unparseable":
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
    def __init__(self, mode):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(mode))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        port = self.server.server_address[1]
        return "http://127.0.0.1:%d/mcp" % port

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestExitCodes(unittest.TestCase):
    def test_clean_link_exits_zero(self):
        with FakeServer("clean") as url:
            code, out, _ = run_cli(["https://www.google.com", "--endpoint", url])
        self.assertEqual(code, 0)
        self.assertIn("no flags found", out)

    def test_flagged_link_exits_one(self):
        with FakeServer("flagged") as url:
            code, out, _ = run_cli(["https://bad.example.com", "--endpoint", url])
        self.assertEqual(code, 1)
        self.assertIn("FLAGGED", out)

    def test_flagged_wallet_exits_one(self):
        with FakeServer("flagged") as url:
            code, _, _ = run_cli(
                ["0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                 "--type", "wallet", "--endpoint", url])
        self.assertEqual(code, 1)

    def test_clean_email_exits_zero(self):
        with FakeServer("clean") as url:
            code, _, _ = run_cli(
                ["clean@example.com", "--endpoint", url])
        self.assertEqual(code, 0)

    def test_unauthorized_exits_two(self):
        with FakeServer("unauthorized") as url:
            code, _, err = run_cli(["https://www.google.com", "--endpoint", url])
        self.assertEqual(code, 2)
        self.assertIn("401", err)

    def test_unreachable_exits_two(self):
        code, _, err = run_cli(
            ["https://www.google.com", "--endpoint",
             "http://127.0.0.1:1/mcp", "--timeout", "5"])
        self.assertEqual(code, 2)
        self.assertIn("Could not reach", err)

    def test_unparseable_result_exits_two(self):
        with FakeServer("unparseable") as url:
            code, _, err = run_cli(["https://www.google.com", "--endpoint", url])
        self.assertEqual(code, 2)

    def test_json_output_is_valid_json(self):
        with FakeServer("clean") as url:
            code, out, _ = run_cli(
                ["https://www.google.com", "--endpoint", url, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "pass")
        self.assertEqual(data["type"], "url")

    def test_unknown_target_type_exits_two(self):
        with FakeServer("clean") as url:
            code, _, err = run_cli(["not-a-url-or-wallet", "--endpoint", url])
        self.assertEqual(code, 2)
        self.assertIn("--type", err)


if __name__ == "__main__":
    unittest.main()
