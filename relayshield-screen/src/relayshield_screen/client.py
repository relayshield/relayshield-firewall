"""Minimal MCP client over streamable HTTP, standard library only.

Talks to a RelayShield MCP endpoint with plain JSON responses
(Accept: application/json). Sends initialize, then tools/call.
Captures an Mcp-Session-Id header when the server returns one and
replays it on later requests.

Raises EndpointError for every failure mode, with a message that says
what happened and what to do about it. The CLI maps EndpointError to
exit code 2, so CI can tell "the check did not run" apart from "the
verdict is bad".
"""

import json
import urllib.error
import urllib.request

DEFAULT_ENDPOINT = "https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp"
DEFAULT_TIMEOUT = 60


class EndpointError(Exception):
    """The endpoint could not be reached, refused auth, or misbehaved."""

    def __init__(self, message, hint=None):
        super().__init__(message)
        self.message = message
        self.hint = hint


def _parse_response_body(body):
    """Parse a plain JSON body, or an SSE stream of data: frames."""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        raise EndpointError("The endpoint returned an empty response.")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    payload = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            try:
                payload = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
    if payload is None:
        raise EndpointError("The endpoint returned a response that is not JSON.")
    return payload


class MCPClient:
    def __init__(self, endpoint=DEFAULT_ENDPOINT, token=None, timeout=DEFAULT_TIMEOUT):
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.session_id = None
        self._next_id = 1

    def _post(self, payload, expect_response=True):
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        request = urllib.request.Request(
            self.endpoint, data=data, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                session = response.headers.get("Mcp-Session-Id")
                if session:
                    self.session_id = session
                if not expect_response:
                    response.read()
                    return {}
                return _parse_response_body(response.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                raise EndpointError(
                    "Authentication failed (HTTP 401). The endpoint needs a "
                    "RelayShield token.",
                    hint=(
                        "Get a free token from the RelayShield console "
                        "(free tier: 50 screened calls a month), then pass "
                        "it with --token or set RELAYSHIELD_TOKEN."
                    ),
                )
            if exc.code == 403:
                raise EndpointError(
                    "Access denied (HTTP 403). The token is not allowed to "
                    "use this endpoint.",
                    hint="Check that the token belongs to a tenant with access to this endpoint.",
                )
            if exc.code == 429:
                raise EndpointError(
                    "Rate limited (HTTP 429). The endpoint asked us to slow down.",
                    hint="Wait a minute and run the check again.",
                )
            raise EndpointError(
                "The endpoint returned HTTP %d." % exc.code,
                hint="The endpoint may be down. Try again in a minute.",
            )
        except urllib.error.URLError as exc:
            raise EndpointError(
                "Could not reach the endpoint at %s (%s)."
                % (self.endpoint, exc.reason),
                hint=(
                    "Check your network connection and that the endpoint URL "
                    "is correct. The check did not run."
                ),
            )
        except TimeoutError:
            raise EndpointError(
                "The endpoint at %s did not answer within %d seconds."
                % (self.endpoint, self.timeout),
                hint="The check did not run. Try again, or raise --timeout.",
            )
        except OSError as exc:
            raise EndpointError(
                "Network error talking to %s (%s)." % (self.endpoint, exc),
                hint="The check did not run.",
            )

    def _rpc(self, method, params=None):
        payload = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        self._next_id += 1
        if params is not None:
            payload["params"] = params
        response = self._post(payload)
        if "error" in response:
            error = response["error"]
            raise EndpointError(
                "The endpoint returned a JSON-RPC error: %s"
                % error.get("message", error),
                hint="The check did not run.",
            )
        return response.get("result", {})

    def initialize(self):
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "relayshield-screen", "version": "0.1.0"},
            },
        )
        notification = {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }
        self._post(notification, expect_response=False)

    def list_tools(self):
        """List the tools a server exposes. Returns a list of tool names.

        Used to fingerprint an MCP server for quarantine: a server
        whose tool list changes is a changed server. Raises
        EndpointError when the server does not answer tools/list.
        """
        result = self._rpc("tools/list")
        tools = result.get("tools", [])
        return [tool.get("name", "") for tool in tools if isinstance(tool, dict)]

    def call_tool(self, name, arguments):
        """Call one tool. Returns the result text."""
        result = self._rpc(
            "tools/call", {"name": name, "arguments": arguments}
        )
        if result.get("isError"):
            content = result.get("content", [])
            text = content[0].get("text", "") if content else ""
            raise EndpointError(
                "The endpoint reported an error for tool %s: %s" % (name, text),
                hint="The check did not run.",
            )
        structured = result.get("structuredContent") or {}
        if isinstance(structured, dict) and structured.get("result"):
            return structured["result"]
        content = result.get("content", [])
        if content and content[0].get("text"):
            return content[0]["text"]
        raise EndpointError(
            "The endpoint returned an empty result for tool %s." % name,
            hint="The check did not run.",
        )
