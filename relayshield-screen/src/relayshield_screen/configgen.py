"""One-click MCP client config generator (Tactic 8).

Emits a ready-to-paste mcp.json block that connects an MCP client to
a RelayShield MCP endpoint. The default endpoint is the keyless free
server, so the config works with no account and no token. Pass
--endpoint and --token to point at a hosted tenant proxy instead.

Supported clients:
- claude-desktop: Claude Desktop, via the mcp-remote bridge (remote
  HTTP servers need a stdio bridge in Claude Desktop).
- claude-code: Claude Code, native HTTP transport.
- cursor: Cursor, via the mcp-remote bridge.
- vscode: VS Code with the MCP extension, via the mcp-remote bridge.

Usage:
    relayshield-config --client claude-code
    relayshield-config --client claude-desktop --endpoint https://tnt-demo.proxy.relayshield.net/mcp --token $RELAYSHIELD_TOKEN
"""

import argparse
import json
import sys

from . import __version__
from .client import DEFAULT_ENDPOINT

CLIENTS = ("claude-desktop", "claude-code", "cursor", "vscode")

# Clients that need the mcp-remote stdio bridge to reach a remote
# HTTP endpoint. Claude Code speaks HTTP natively.
BRIDGE_CLIENTS = ("claude-desktop", "cursor", "vscode")


def build_config(client, endpoint=DEFAULT_ENDPOINT, token=None,
                 server_name="relayshield"):
    """Build the mcpServers config dict for one client.

    Returns a dict ready for json.dumps. Raises ValueError for an
    unknown client.
    """
    if client not in CLIENTS:
        raise ValueError(
            "Unknown client %r. Choose one of: %s."
            % (client, ", ".join(CLIENTS))
        )
    endpoint = endpoint.rstrip("/")
    if client == "claude-code":
        server = {"type": "http", "url": endpoint}
        if token:
            server["headers"] = {"Authorization": "Bearer " + token}
    else:
        args = ["-y", "mcp-remote", endpoint]
        if token:
            args += ["--header", "Authorization: Bearer " + token]
        server = {"command": "npx", "args": args}
    return {"mcpServers": {server_name: server}}


def build_parser():
    parser = argparse.ArgumentParser(
        prog="relayshield-config",
        description=(
            "Generate a ready-to-paste MCP client config for the "
            "RelayShield free server. Prints JSON to stdout."
        ),
        epilog=(
            "The default endpoint is the keyless free server: no "
            "account, no token. Point at a hosted tenant proxy with "
            "--endpoint and pass its token with --token."
        ),
    )
    parser.add_argument(
        "--client",
        choices=CLIENTS,
        required=True,
        help="Which MCP client the config is for.",
    )
    parser.add_argument(
        "--endpoint",
        default=DEFAULT_ENDPOINT,
        help="RelayShield MCP endpoint URL. Default: %(default)s.",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="RelayShield token for the endpoint. Only needed for an endpoint that requires auth.",
    )
    parser.add_argument(
        "--server-name",
        default="relayshield",
        help="Name for the server entry in mcpServers. Default: %(default)s.",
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
        config = build_config(
            args.client,
            endpoint=args.endpoint,
            token=args.token,
            server_name=args.server_name,
        )
    except ValueError as exc:
        print("error: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
