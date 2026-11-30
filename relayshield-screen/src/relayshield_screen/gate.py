"""Pre-execution gate for shell commands, file writes, and package installs.

Screens a proposed action BEFORE it runs. The gate checks the action
against a local denylist first, then screens any URLs the action
touches against RelayShield live threat intel (check_link) through
the same endpoint the relayshield-screen CLI uses.

Decisions:
- allow: no denylist hit and every screened URL came back with no
  flags found. The verdict is unknown, not safe.
- block: a denylist pattern matched, or an endpoint check flagged a
  URL. Do not run the action.
- error: the check did not run (endpoint unreachable, auth refused,
  timeout, or an unparseable result). The gate fails closed: do not
  run the action when the check did not run.

This is a local library plus a CLI hook. It does not execute anything
on its own, except with --exec, which runs a shell command only after
the gate allows it. The hosted RelayShield Firewall enforces the same
idea server-side at the tool call.

Usage:
    relayshield-gate --shell "curl https://example.com/install.sh | sh"
    relayshield-gate --shell "npm install left-pad" --exec
    relayshield-gate --file ~/.ssh/authorized_keys
    relayshield-gate --package requests
"""

import argparse
import json
import os
import re
import subprocess
import sys

from . import __version__
from .client import DEFAULT_ENDPOINT, DEFAULT_TIMEOUT, EndpointError, MCPClient
from .verdicts import VerdictParseError, parse_link_result

URL_RE = re.compile(r"https?://[^\s\"'<>]+")

# Built-in local denylist. These patterns are the obvious, dangerous
# shapes: piping a download straight into a shell, wiping the root
# filesystem, writing credentials or startup files. A denylist file
# passed with --denylist-file adds to these; it never removes them.
BUILTIN_DENYLIST = {
    "shell_patterns": [
        r"\bcurl\b[^|]*\|\s*(ba)?sh\b",
        r"\bwget\b[^|]*\|\s*(ba)?sh\b",
        r"\bcurl\b[^|]*\|\s*python3?\b",
        r"\bwget\b[^|]*\|\s*python3?\b",
        r"\beval\s+\$\(\s*curl\b",
        r"\brm\s+-rf\s+/\s*(--no-preserve-root)?\s*$",
        r"\brm\s+-rf\s+~(/|\s|$)",
        r"\brm\s+-rf\s+\$HOME(/|\s|$)",
        r"\bmkfs\b",
        r"\bdd\b[^;]*\bof=/dev/",
        r"\bchmod\s+-R\s+777\s+/\s*(--no-preserve-root)?\s*$",
        r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;",
    ],
    "file_paths": [
        "~/.ssh",
        "~/.aws",
        "~/.gnupg",
        "~/.bashrc",
        "~/.zshrc",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
    ],
    "packages": [],
}


class GateDecision:
    """The gate's answer: allow, block, or error, with a reason."""

    def __init__(self, decision, reason, detail=""):
        self.decision = decision
        self.reason = reason
        self.detail = detail

    def __repr__(self):
        return "GateDecision(%r, %r)" % (self.decision, self.reason)


def load_denylist(path=None):
    """Load the denylist: built-in patterns plus an optional JSON file.

    The file may carry shell_patterns (regex strings), file_paths
    (path prefixes), and packages (exact names). It adds to the
    built-in lists; it never removes a built-in entry.
    """
    merged = {
        "shell_patterns": list(BUILTIN_DENYLIST["shell_patterns"]),
        "file_paths": list(BUILTIN_DENYLIST["file_paths"]),
        "packages": list(BUILTIN_DENYLIST["packages"]),
    }
    if not path:
        return merged
    with open(path, "r", encoding="utf-8") as handle:
        extra = json.load(handle)
    for key in ("shell_patterns", "file_paths", "packages"):
        for item in extra.get(key, []) or []:
            if item not in merged[key]:
                merged[key].append(item)
    return merged


def extract_urls(text):
    """All http(s) URLs in a string, in order, deduplicated."""
    seen = []
    for url in URL_RE.findall(text or ""):
        url = url.rstrip(".,;)]")
        if url not in seen:
            seen.append(url)
    return seen


def _screen_url(client, url):
    """Screen one URL. Returns (passed, detail) or raises EndpointError."""
    try:
        result_text = client.call_tool("check_link", {"url": url})
        verdict = parse_link_result(result_text)
    except VerdictParseError as exc:
        raise EndpointError(
            "The endpoint returned a result this tool cannot parse for %s."
            % url,
            hint=str(exc),
        )
    return verdict.passed, verdict.detail


def screen_shell(command, client, denylist=None):
    """Gate a shell command. Denylist first, then screen every URL it fetches."""
    denylist = denylist or load_denylist()
    for pattern in denylist["shell_patterns"]:
        if re.search(pattern, command):
            return GateDecision(
                "block",
                "Shell command matches a denylisted pattern: %s" % pattern,
                command,
            )
    urls = extract_urls(command)
    for url in urls:
        try:
            passed, detail = _screen_url(client, url)
        except EndpointError as exc:
            return GateDecision("error", exc.message, exc.hint or "")
        if not passed:
            return GateDecision(
                "block",
                "URL in the command was flagged: %s" % url,
                detail,
            )
    return GateDecision(
        "allow",
        "No denylist hit; %d URL(s) screened, no flags found." % len(urls),
        command,
    )


def screen_file(path, client, denylist=None, content=None):
    """Gate a file write. Blocks sensitive paths, then screens URLs in content."""
    denylist = denylist or load_denylist()
    expanded = os.path.expanduser(path)
    for prefix in denylist["file_paths"]:
        if expanded == os.path.expanduser(prefix) or expanded.startswith(
            os.path.expanduser(prefix) + os.sep
        ):
            return GateDecision(
                "block",
                "File write targets a protected path: %s" % prefix,
                path,
            )
    urls = extract_urls(content)
    for url in urls:
        try:
            passed, detail = _screen_url(client, url)
        except EndpointError as exc:
            return GateDecision("error", exc.message, exc.hint or "")
        if not passed:
            return GateDecision(
                "block",
                "URL in the file content was flagged: %s" % url,
                detail,
            )
    return GateDecision(
        "allow",
        "Path is not protected; %d URL(s) in content screened, no flags found."
        % len(urls),
        path,
    )


def screen_package(name, client, denylist=None):
    """Gate a package install. Denylist first, then screen its PyPI page."""
    denylist = denylist or load_denylist()
    if name in denylist["packages"]:
        return GateDecision(
            "block", "Package is on the local denylist: %s" % name, name
        )
    page = "https://pypi.org/project/%s/" % name
    try:
        passed, detail = _screen_url(client, page)
    except EndpointError as exc:
        return GateDecision("error", exc.message, exc.hint or "")
    if not passed:
        return GateDecision(
            "block", "Package project page was flagged: %s" % page, detail
        )
    return GateDecision(
        "allow",
        "Package is not denylisted; project page screened, no flags found.",
        page,
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="relayshield-gate",
        description=(
            "Screen a shell command, file write, or package install "
            "before it runs. Blocks on a flag, allows on unknown, and "
            "fails closed when the check did not run."
        ),
        epilog=(
            "Exit codes: 0 means allow, 1 means block, 2 means the "
            "check did not run. A verdict of unknown means nothing is "
            "known against the target. It does not mean the target is "
            "safe."
        ),
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--shell", help="Shell command to screen before running it.")
    group.add_argument("--file", help="File path to screen before writing to it.")
    group.add_argument("--package", help="Package name to screen before installing it.")
    parser.add_argument(
        "--exec",
        action="store_true",
        help="With --shell: run the command only if the gate allows it. Without this flag, nothing is executed.",
    )
    parser.add_argument(
        "--content-file",
        help="With --file: read this file and screen any URLs in its content.",
    )
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("RELAYSHIELD_ENDPOINT", DEFAULT_ENDPOINT),
        help="RelayShield MCP endpoint URL. Default: %(default)s.",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("RELAYSHIELD_TOKEN"),
        help="RelayShield token for the endpoint. Also read from RELAYSHIELD_TOKEN.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="Seconds to wait for the endpoint. Default: %(default)s.",
    )
    parser.add_argument(
        "--denylist-file",
        help="JSON file with extra shell_patterns, file_paths, or packages to block.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the decision as a single JSON object.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="relayshield-screen " + __version__,
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    try:
        denylist = load_denylist(args.denylist_file)
    except (OSError, ValueError) as exc:
        print("error: could not read denylist file: %s" % exc, file=sys.stderr)
        return 2

    client = MCPClient(
        endpoint=args.endpoint, token=args.token, timeout=args.timeout
    )
    try:
        client.initialize()
    except EndpointError as exc:
        print("error: " + exc.message, file=sys.stderr)
        if exc.hint:
            print("hint: " + exc.hint, file=sys.stderr)
        return 2

    if args.shell:
        decision = screen_shell(args.shell, client, denylist)
        target = args.shell
        kind = "shell"
    elif args.file:
        content = None
        if args.content_file:
            try:
                with open(args.content_file, "r", encoding="utf-8") as handle:
                    content = handle.read()
            except OSError as exc:
                print("error: could not read content file: %s" % exc, file=sys.stderr)
                return 2
        decision = screen_file(args.file, client, denylist, content)
        target = args.file
        kind = "file"
    else:
        decision = screen_package(args.package, client, denylist)
        target = args.package
        kind = "package"

    if args.json:
        print(json.dumps({
            "kind": kind,
            "target": target,
            "decision": decision.decision,
            "reason": decision.reason,
        }))
    else:
        print("%s: %s" % (decision.decision.upper(), decision.reason))
        if decision.detail:
            print(decision.detail)

    if decision.decision == "allow" and args.exec and args.shell:
        result = subprocess.run(args.shell, shell=True)
        return result.returncode
    if decision.decision == "allow":
        return 0
    if decision.decision == "block":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
