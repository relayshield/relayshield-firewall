/**
 * Minimal MCP client over streamable HTTP, using only the global fetch.
 *
 * Talks to a RelayShield MCP endpoint with plain JSON responses
 * (Accept: application/json). Sends initialize, then tools/call.
 * Captures an Mcp-Session-Id header when the server returns one and
 * replays it on later requests.
 *
 * This is a direct mirror of the Python relayshield-screen client
 * (standard library only, verified live against the free endpoint).
 * It is deliberately not built on @modelcontextprotocol/sdk: the
 * client only needs three JSON-RPC methods, and the official SDK
 * would add many transitive dependencies for that. Swapping the
 * transport for the SDK later is a contained change to this file.
 *
 * Raises EndpointError for every failure mode, with a message that
 * says what happened and what to do about it. The CLI maps
 * EndpointError to exit code 2, so CI can tell "the check did not
 * run" apart from "the verdict is bad".
 */

export const DEFAULT_ENDPOINT =
  "https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp";
export const DEFAULT_TIMEOUT = 60;

export class EndpointError extends Error {
  /**
   * @param {string} message What happened.
   * @param {string} [hint] What to do about it.
   */
  constructor(message, hint = null) {
    super(message);
    this.name = "EndpointError";
    this.message = message;
    this.hint = hint;
  }
}

/**
 * Parse a plain JSON body, or an SSE stream of data: frames.
 *
 * @param {string} body Raw response text.
 * @returns {object} Parsed JSON-RPC payload.
 */
export function parseResponseBody(body) {
  const text = body.trim();
  if (!text) {
    throw new EndpointError("The endpoint returned an empty response.");
  }
  try {
    return JSON.parse(text);
  } catch {
    // Not plain JSON: try SSE data: frames.
  }
  let payload = null;
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.startsWith("data:")) {
      try {
        payload = JSON.parse(trimmed.slice(5).trim());
      } catch {
        continue;
      }
    }
  }
  if (payload === null) {
    throw new EndpointError(
      "The endpoint returned a response that is not JSON."
    );
  }
  return payload;
}

export class MCPClient {
  /**
   * @param {object} [options]
   * @param {string} [options.endpoint] MCP endpoint URL.
   * @param {string} [options.token] Bearer token for the endpoint.
   * @param {number} [options.timeout] Seconds to wait for a response.
   * @param {string} [options.clientName] Name sent in clientInfo.
   * @param {string} [options.clientVersion] Version sent in clientInfo.
   */
  constructor({
    endpoint = DEFAULT_ENDPOINT,
    token = null,
    timeout = DEFAULT_TIMEOUT,
    clientName = "relayshield-screen",
    clientVersion = "0.1.1",
  } = {}) {
    this.endpoint = endpoint.replace(/\/+$/, "");
    this.token = token;
    this.timeout = timeout;
    this.clientName = clientName;
    this.clientVersion = clientVersion;
    this.sessionId = null;
    this._nextId = 1;
  }

  async _post(payload, { expectResponse = true } = {}) {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }
    let response;
    try {
      response = await fetch(this.endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeout * 1000),
      });
    } catch (err) {
      if (err.name === "TimeoutError" || err.name === "AbortError") {
        throw new EndpointError(
          `The endpoint at ${this.endpoint} did not answer within ${this.timeout} seconds.`,
          "The check did not run. Try again, or raise --timeout."
        );
      }
      throw new EndpointError(
        `Network error talking to ${this.endpoint} (${err.message}).`,
        "The check did not run."
      );
    }
    const session = response.headers.get("Mcp-Session-Id");
    if (session) {
      this.sessionId = session;
    }
    if (!expectResponse) {
      // Drain the body so the connection can close cleanly.
      await response.text().catch(() => {});
      return {};
    }
    if (!response.ok) {
      if (response.status === 401) {
        throw new EndpointError(
          "Authentication failed (HTTP 401). The endpoint needs a RelayShield token.",
          "Get a free token from the RelayShield console, then pass it with --token or set RELAYSHIELD_TOKEN."
        );
      }
      if (response.status === 403) {
        throw new EndpointError(
          "Access denied (HTTP 403). The token is not allowed to use this endpoint.",
          "Check that the token belongs to a tenant with access to this endpoint."
        );
      }
      if (response.status === 429) {
        throw new EndpointError(
          "Rate limited (HTTP 429). The endpoint asked us to slow down.",
          "Wait a minute and run the check again."
        );
      }
      throw new EndpointError(
        `The endpoint returned HTTP ${response.status}.`,
        "The endpoint may be down. Try again in a minute."
      );
    }
    return parseResponseBody(await response.text());
  }

  async _rpc(method, params = null) {
    const payload = {
      jsonrpc: "2.0",
      id: this._nextId,
      method,
    };
    this._nextId += 1;
    if (params !== null) {
      payload.params = params;
    }
    const response = await this._post(payload);
    if (response.error) {
      const error = response.error;
      throw new EndpointError(
        `The endpoint returned a JSON-RPC error: ${error.message ?? error}`,
        "The check did not run."
      );
    }
    return response.result ?? {};
  }

  async initialize() {
    await this._rpc("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: this.clientName, version: this.clientVersion },
    });
    await this._post(
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { expectResponse: false }
    );
  }

  /**
   * List the tools a server exposes. Returns a list of tool names.
   *
   * Used to fingerprint an MCP server for quarantine: a server
   * whose tool list changes is a changed server. Raises
   * EndpointError when the server does not answer tools/list.
   *
   * @returns {Promise<string[]>}
   */
  async listTools() {
    const result = await this._rpc("tools/list");
    const tools = result.tools ?? [];
    return tools.filter((t) => t && typeof t === "object").map((t) => t.name ?? "");
  }

  /**
   * Call one tool. Returns the result text.
   *
   * @param {string} name Tool name.
   * @param {object} args Tool arguments.
   * @returns {Promise<string>}
   */
  async callTool(name, args) {
    const result = await this._rpc("tools/call", { name, arguments: args });
    if (result.isError) {
      const content = result.content ?? [];
      const text = content.length > 0 ? content[0].text ?? "" : "";
      throw new EndpointError(
        `The endpoint reported an error for tool ${name}: ${text}`,
        "The check did not run."
      );
    }
    const structured = result.structuredContent ?? {};
    if (structured && typeof structured === "object" && structured.result) {
      return structured.result;
    }
    const content = result.content ?? [];
    if (content.length > 0 && content[0].text) {
      return content[0].text;
    }
    throw new EndpointError(
      `The endpoint returned an empty result for tool ${name}.`,
      "The check did not run."
    );
  }
}
