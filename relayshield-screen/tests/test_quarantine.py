"""Quarantine plus approve/deny tests.

Unit tests for the fingerprint and the state store, and end-to-end
CLI tests against a fake in-process MCP server: a new server is
quarantined, an approved server screens normally, a server whose
tool list changed goes back to quarantine, and a flagged server
cannot be approved.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from relayshield_screen.cli import main
from relayshield_screen.quarantine import (
    QuarantineStore,
    compute_fingerprint,
)
from fakes import FakeServer


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestFingerprint(unittest.TestCase):
    def test_same_input_same_fingerprint(self):
        self.assertEqual(
            compute_fingerprint("https://a.example.com/mcp", ["check_link"]),
            compute_fingerprint("https://a.example.com/mcp", ["check_link"]),
        )

    def test_tool_order_does_not_matter(self):
        self.assertEqual(
            compute_fingerprint("https://a.example.com/mcp", ["b", "a"]),
            compute_fingerprint("https://a.example.com/mcp", ["a", "b"]),
        )

    def test_tool_change_changes_fingerprint(self):
        self.assertNotEqual(
            compute_fingerprint("https://a.example.com/mcp", ["check_link"]),
            compute_fingerprint(
                "https://a.example.com/mcp", ["check_link", "new_tool"]),
        )

    def test_url_change_changes_fingerprint(self):
        self.assertNotEqual(
            compute_fingerprint("https://a.example.com/mcp", ["check_link"]),
            compute_fingerprint("https://b.example.com/mcp", ["check_link"]),
        )

    def test_unlisted_server_fingerprints_on_url_alone(self):
        fp = compute_fingerprint("https://a.example.com/mcp", None)
        self.assertNotEqual(
            fp, compute_fingerprint("https://a.example.com/mcp", []))


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_server_is_new(self):
        store = QuarantineStore(self.path)
        status, _ = store.check("https://a.example.com/mcp", "abc")
        self.assertEqual(status, "new")

    def test_approve_then_check_is_approved(self):
        store = QuarantineStore(self.path)
        store.approve("https://a.example.com/mcp", "abc")
        status, _ = store.check("https://a.example.com/mcp", "abc")
        self.assertEqual(status, "approved")

    def test_changed_fingerprint_is_changed(self):
        store = QuarantineStore(self.path)
        store.approve("https://a.example.com/mcp", "abc")
        status, _ = store.check("https://a.example.com/mcp", "def")
        self.assertEqual(status, "changed")

    def test_state_survives_reload(self):
        store = QuarantineStore(self.path)
        store.approve("https://a.example.com/mcp", "abc")
        reloaded = QuarantineStore(self.path)
        status, _ = reloaded.check("https://a.example.com/mcp", "abc")
        self.assertEqual(status, "approved")

    def test_corrupt_state_file_is_treated_as_empty(self):
        with open(self.path, "w") as handle:
            handle.write("not json at all")
        store = QuarantineStore(self.path)
        status, _ = store.check("https://a.example.com/mcp", "abc")
        self.assertEqual(status, "new")


class TestCliQuarantine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def screen_args(self, url, extra=None):
        args = [url, "--type", "mcp-server", "--endpoint", url,
                "--state-file", self.state]
        return args + (extra or [])

    def test_new_server_quarantined_exit_three(self):
        with FakeServer("clean") as url:
            code, out, _ = run_cli(
                self.screen_args(url, ["--quarantine"]))
        self.assertEqual(code, 3)
        self.assertIn("QUARANTINED", out)
        self.assertIn("never been seen", out)

    def test_approved_server_screens_normally(self):
        with FakeServer("clean") as url:
            code, _, _ = run_cli(self.screen_args(url, ["--approve"]))
            self.assertEqual(code, 0)
            code, out, _ = run_cli(
                self.screen_args(url, ["--quarantine"]))
        self.assertEqual(code, 0)
        self.assertIn("no flags found", out)

    def test_changed_server_goes_back_to_quarantine(self):
        # Approve a server, then change its tool list in place: the
        # same URL now has a different fingerprint, so --quarantine
        # holds it again with exit 3.
        server = FakeServer("clean", tools=["check_link"])
        with server as url:
            code, _, _ = run_cli(self.screen_args(url, ["--approve"]))
            self.assertEqual(code, 0)
            server.state.tools = ["check_link", "new_tool"]
            code, out, _ = run_cli(
                self.screen_args(url, ["--quarantine"]))
        self.assertEqual(code, 3)
        self.assertIn("QUARANTINED", out)
        self.assertIn("changed", out)

    def test_reapprove_after_change_clears_quarantine(self):
        server = FakeServer("clean", tools=["check_link"])
        with server as url:
            code, _, _ = run_cli(self.screen_args(url, ["--approve"]))
            self.assertEqual(code, 0)
            server.state.tools = ["check_link", "new_tool"]
            code, _, _ = run_cli(
                self.screen_args(url, ["--quarantine"]))
            self.assertEqual(code, 3)
            code, _, _ = run_cli(self.screen_args(url, ["--approve"]))
            self.assertEqual(code, 0)
            code, out, _ = run_cli(
                self.screen_args(url, ["--quarantine"]))
        self.assertEqual(code, 0)
        self.assertIn("no flags found", out)

    def test_flagged_server_cannot_be_approved(self):
        with FakeServer("flagged") as url:
            code, _, err = run_cli(self.screen_args(url, ["--approve"]))
        self.assertEqual(code, 1)
        self.assertIn("Not approved", err)
        store = QuarantineStore(self.state)
        status, _ = store.check(url, compute_fingerprint(url, ["check_link"]))
        self.assertEqual(status, "new")

    def test_quarantine_json_output(self):
        with FakeServer("clean") as url:
            code, out, _ = run_cli(
                self.screen_args(url, ["--quarantine", "--json"]))
        self.assertEqual(code, 3)
        data = json.loads(out)
        self.assertEqual(data["quarantine"], "new")

    def test_approve_requires_mcp_server_type(self):
        with FakeServer("clean") as url:
            code, _, err = run_cli(
                ["https://www.google.com", "--endpoint", url, "--approve"])
        self.assertEqual(code, 2)
        self.assertIn("--approve", err)


if __name__ == "__main__":
    unittest.main()
