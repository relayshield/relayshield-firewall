"""relayshield-screen command line interface.

Screen an MCP server URL, a URL, a wallet address, or an email address
against RelayShield live threat intel, and print a verdict.

Exit codes:
- 0: screened, no flags found. The verdict is unknown, not safe.
- 1: flagged. The target matched the threat corpus, carries wallet
  risk, or appeared in breaches. CI should fail the build.
- 2: the check did not run. The endpoint was unreachable, refused
  auth, timed out, or returned a result we could not parse. CI should
  treat this as a failed check, not a pass.
- 3: quarantined. With --quarantine, the MCP server is new or its
  fingerprint changed, and it has not been approved. Approve it with
  --approve, then screen it again.

This tool screens and reports. It does not enforce anything except
the local quarantine check (--quarantine), which holds an unapproved
MCP server before it is screened. The hosted RelayShield Firewall is
what enforces server-side.
"""

import argparse
import json
import os
import re
import sys

from . import __version__
from .client import DEFAULT_ENDPOINT, DEFAULT_TIMEOUT, EndpointError, MCPClient
from .quarantine import QuarantineStore, compute_fingerprint
from .verdicts import (
    VerdictParseError,
    parse_breach_result,
    parse_link_result,
    parse_wallet_result,
)

EVM_WALLET_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# What each screen type calls on the endpoint. An MCP server URL is
# screened with check_link: the server URL is checked against the
# threat corpus for phishing, malware, and scam abuse, and its domain
# age is reported. There is no typosquat or registration-age check on
# the free endpoint, so this tool does not claim one.
SCREENS = {
    "mcp-server": {
        "tool": "check_link",
        "arguments": lambda target: {"url": target},
        "parse": parse_link_result,
        "label": "MCP server",
    },
    "url": {
        "tool": "check_link",
        "arguments": lambda target: {"url": target},
        "parse": parse_link_result,
        "label": "URL",
    },
    "wallet": {
        "tool": "check_wallet",
        "arguments": lambda target: {"address": target},
        "parse": parse_wallet_result,
        "label": "Wallet",
    },
    "email": {
        "tool": "check_breach",
        "arguments": lambda target: {"email": target},
        "parse": parse_breach_result,
        "label": "Email",
    },
}


def detect_type(target):
    """Guess the screen type from the target string."""
    if target.startswith("http://") or target.startswith("https://"):
        return "url"
    if "@" in target and "." in target.split("@")[-1]:
        return "email"
    if EVM_WALLET_RE.match(target):
        return "wallet"
    return None


def build_parser():
    parser = argparse.ArgumentParser(
        prog="relayshield-screen",
        description=(
            "Screen an MCP server, URL, wallet, or email against "
            "RelayShield live threat intel. Prints a verdict and exits "
            "non-zero when the verdict is bad, so CI can fail the build."
        ),
        epilog=(
            "Exit codes: 0 means no flags found, 1 means flagged, "
            "2 means the check did not run. A verdict of unknown means "
            "nothing is known against the target. It does not mean the "
            "target is safe."
        ),
    )
    parser.add_argument("target", help="MCP server URL, URL, wallet address, or email address to screen.")
    parser.add_argument(
        "--type",
        dest="screen_type",
        choices=["auto", "mcp-server", "url", "wallet", "email"],
        default="auto",
        help="What the target is. Default auto: a URL is screened as a link, an address with @ as an email breach check, a 0x address as a wallet.",
    )
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("RELAYSHIELD_ENDPOINT", DEFAULT_ENDPOINT),
        help="RelayShield MCP endpoint URL. Default: %(default)s. Override with RELAYSHIELD_ENDPOINT.",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("RELAYSHIELD_TOKEN"),
        help="RelayShield token for the endpoint. Also read from RELAYSHIELD_TOKEN. The free tier needs no card, and gives 50 screened calls a month.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="Seconds to wait for the endpoint. Default: %(default)s.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the verdict as a single JSON object instead of human-readable text.",
    )
    parser.add_argument(
        "--quarantine",
        action="store_true",
        help="MCP servers only: hold a new server, or one whose fingerprint changed, in quarantine and exit 3 until it is approved with --approve.",
    )
    parser.add_argument(
        "--approve",
        action="store_true",
        help="MCP servers only: screen the server, and if it is not flagged, record its fingerprint as approved. Refuses to approve a flagged server.",
    )
    parser.add_argument(
        "--state-file",
        default=os.environ.get("RELAYSHIELD_SCREEN_STATE_FILE"),
        help="Path to the local quarantine state file. Default: ~/.relayshield-screen/state.json. Also read from RELAYSHIELD_SCREEN_STATE_FILE.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="relayshield-screen " + __version__,
    )
    return parser


def fetch_fingerprint(target, timeout):
    """Fingerprint an MCP server: its URL plus its exposed tool list.

    Talks to the target server directly with tools/list. When the
    server does not answer, the fingerprint covers the URL alone, and
    a server that later starts answering changes fingerprint.
    Returns (fingerprint, tools_or_None).
    """
    probe = MCPClient(endpoint=target, timeout=timeout)
    try:
        probe.initialize()
        tools = probe.list_tools()
    except EndpointError:
        return compute_fingerprint(target, None), None
    return compute_fingerprint(target, tools), tools


def fail(message, hint=None):
    print("error: " + message, file=sys.stderr)
    if hint:
        print("hint: " + hint, file=sys.stderr)
    return 2


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "skill-fingerprint":
        from .skill_fingerprint import main as skill_fingerprint_main
        return skill_fingerprint_main(argv[1:])
    args = build_parser().parse_args(argv)

    screen_type = args.screen_type
    if screen_type == "auto":
        screen_type = detect_type(args.target)
        if screen_type is None:
            return fail(
                "Could not tell what %r is. Pass --type mcp-server, --type url, "
                "--type wallet, or --type email." % args.target
            )

    if args.approve and screen_type != "mcp-server":
        return fail("--approve only applies to MCP servers. Pass --type mcp-server.")
    if args.quarantine and screen_type != "mcp-server":
        print(
            "note: --quarantine only applies to MCP servers; screening this "
            "target without a quarantine check.",
            file=sys.stderr,
        )

    store = None
    fingerprint = None
    if screen_type == "mcp-server" and (args.quarantine or args.approve):
        fingerprint, _tools = fetch_fingerprint(args.target, args.timeout)
        store = (
            QuarantineStore(args.state_file)
            if args.state_file
            else QuarantineStore()
        )

    if args.quarantine and screen_type == "mcp-server":
        status, _record = store.check(args.target, fingerprint)
        if status != "approved":
            store.record_seen(args.target, fingerprint)
            if args.json:
                print(json.dumps({
                    "target": args.target,
                    "type": screen_type,
                    "quarantine": status,
                    "fingerprint": fingerprint,
                }))
            else:
                if status == "new":
                    print(
                        "QUARANTINED: %s has never been seen before."
                        % args.target
                    )
                else:
                    print(
                        "QUARANTINED: %s changed since it was approved "
                        "(fingerprint %s)." % (args.target, fingerprint[:12])
                    )
                print(
                    "Run with --approve to approve this server, then "
                    "screen it again."
                )
            return 3
        store.save()

    screen = SCREENS[screen_type]
    client = MCPClient(
        endpoint=args.endpoint, token=args.token, timeout=args.timeout
    )
    try:
        client.initialize()
        result_text = client.call_tool(
            screen["tool"], screen["arguments"](args.target)
        )
        verdict = screen["parse"](result_text)
    except EndpointError as exc:
        return fail(exc.message, exc.hint)
    except VerdictParseError as exc:
        return fail(
            str(exc),
            "The endpoint answered, but the result was not in a form this "
            "tool understands. The check did not run.",
        )

    if args.json:
        print(json.dumps({
            "target": args.target,
            "type": screen_type,
            "tool": screen["tool"],
            "endpoint": args.endpoint,
            "verdict": "flag" if not verdict.passed else "pass",
            "label": verdict.label,
            "detail": verdict.detail,
        }))
    else:
        status = "FLAGGED" if not verdict.passed else "no flags found"
        print("%s: %s (%s)" % (screen["label"], args.target, status))
        print(verdict.detail)
        if verdict.passed:
            print(
                "Note: no flags found means nothing is known against this "
                "target. It does not mean the target is safe."
            )

    if args.approve:
        if not verdict.passed:
            print(
                "Not approved: the server was flagged, so its fingerprint "
                "was not recorded.",
                file=sys.stderr,
            )
            return 1
        store.approve(args.target, fingerprint)
        print(
            "Approved: fingerprint %s recorded." % fingerprint[:12],
            file=sys.stderr if args.json else sys.stdout,
        )

    return 0 if verdict.passed else 1


if __name__ == "__main__":
    sys.exit(main())
