"""relayshield-screen: screen an MCP server, URL, wallet, or email.

Free, open source, no local install beyond pip. Calls a RelayShield
MCP endpoint (streamable HTTP, JSON-RPC) and prints a verdict.

Companion tools in this package: relayshield-config generates a
ready-to-paste MCP client config, and relayshield-gate screens a
shell command, file write, or package install before it runs. The
screen CLI also holds a new or changed MCP server in local
quarantine until it is approved (--quarantine / --approve).
"""

__version__ = "0.1.0"
