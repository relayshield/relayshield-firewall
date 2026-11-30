"""Config generator tests.

Covers each client shape, the keyless default endpoint, the token
header, and endpoint overrides. No network calls.
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from relayshield_screen.client import DEFAULT_ENDPOINT
from relayshield_screen.configgen import build_config, main as config_main


def run_config(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = config_main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class TestBuildConfig(unittest.TestCase):
    def test_claude_code_uses_native_http(self):
        config = build_config("claude-code")
        server = config["mcpServers"]["relayshield"]
        self.assertEqual(server["type"], "http")
        self.assertEqual(server["url"], DEFAULT_ENDPOINT)
        self.assertNotIn("headers", server)

    def test_claude_desktop_uses_mcp_remote_bridge(self):
        config = build_config("claude-desktop")
        server = config["mcpServers"]["relayshield"]
        self.assertEqual(server["command"], "npx")
        self.assertEqual(
            server["args"], ["-y", "mcp-remote", DEFAULT_ENDPOINT])

    def test_cursor_and_vscode_use_the_bridge(self):
        for client in ("cursor", "vscode"):
            config = build_config(client)
            server = config["mcpServers"]["relayshield"]
            self.assertEqual(server["command"], "npx")
            self.assertIn("mcp-remote", server["args"])

    def test_token_adds_auth_header(self):
        config = build_config("claude-code", token="tok123")
        server = config["mcpServers"]["relayshield"]
        self.assertEqual(
            server["headers"]["Authorization"], "Bearer tok123")
        config = build_config("claude-desktop", token="tok123")
        server = config["mcpServers"]["relayshield"]
        self.assertIn("Authorization: Bearer tok123", server["args"])

    def test_endpoint_override(self):
        endpoint = "https://tnt-demo.proxy.relayshield.net/mcp"
        config = build_config("claude-code", endpoint=endpoint)
        self.assertEqual(
            config["mcpServers"]["relayshield"]["url"], endpoint)

    def test_server_name_override(self):
        config = build_config("claude-code", server_name="rs-free")
        self.assertIn("rs-free", config["mcpServers"])

    def test_unknown_client_raises(self):
        with self.assertRaises(ValueError):
            build_config("not-a-client")


class TestConfigCli(unittest.TestCase):
    def test_cli_prints_valid_json(self):
        code, out, _ = run_config(["--client", "claude-code"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(
            data["mcpServers"]["relayshield"]["url"], DEFAULT_ENDPOINT)

    def test_cli_with_token_and_endpoint(self):
        code, out, _ = run_config([
            "--client", "claude-desktop",
            "--endpoint", "https://tnt-demo.proxy.relayshield.net/mcp",
            "--token", "tok123",
        ])
        self.assertEqual(code, 0)
        data = json.loads(out)
        args = data["mcpServers"]["relayshield"]["args"]
        self.assertIn("https://tnt-demo.proxy.relayshield.net/mcp", args)
        self.assertIn("Authorization: Bearer tok123", args)

    def test_cli_missing_client_exits_two(self):
        code, _, err = run_config([])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
