/**
 * Fake in-process MCP server for the relayshield-screen tests.
 *
 * Answers initialize, tools/list, and tools/call. The tools list
 * and the check verdicts are mutable per test, so quarantine tests
 * can change the server's fingerprint between runs.
 *
 * Mirror of the Python test fake in relayshield-screen/tests/fakes.py.
 */

import http from "node:http";

export class FakeState {
  constructor(mode = "clean", tools = null) {
    this.mode = mode;
    this.tools = tools ?? ["check_link", "check_wallet"];
  }
}

function verdictText(state, tool) {
  if (state.mode === "flagged") {
    if (tool === "check_link") {
      return "[FLAGGED] https://bad.example.com\nSignals: IOC corpus=True";
    }
    if (tool === "check_wallet") {
      return "Chain: evm | Risk: HIGH\n- Scam: drainer kit.";
    }
    return "Breaches found: 3\n- Adobe (2013-10-04)";
  }
  if (state.mode === "unparseable") {
    return "a result with no verdict in it";
  }
  if (tool === "check_link") {
    return "[UNKNOWN] https://www.google.com\nSignals: IOC corpus=False";
  }
  if (tool === "check_wallet") {
    return "Chain: evm | Risk: LOW\n- No flags.";
  }
  return "Breaches found: 0";
}

function makeHandler(state) {
  return (req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      if (state.mode === "unauthorized") {
        res.writeHead(401, { "Content-Type": "text/plain" });
        res.end("Unauthorized");
        return;
      }
      let payload = {};
      try {
        payload = JSON.parse(body || "{}");
      } catch {
        payload = {};
      }
      const method = payload.method;
      let data = "";
      if (method === "initialize") {
        data = JSON.stringify({
          jsonrpc: "2.0",
          id: payload.id,
          result: { capabilities: {} },
        });
      } else if (method === "notifications/initialized") {
        data = "";
      } else if (method === "tools/list") {
        data = JSON.stringify({
          jsonrpc: "2.0",
          id: payload.id,
          result: { tools: state.tools.map((name) => ({ name })) },
        });
      } else if (method === "tools/call") {
        const tool = payload.params?.name;
        const text = verdictText(state, tool);
        data = JSON.stringify({
          jsonrpc: "2.0",
          id: payload.id,
          result: {
            content: [{ type: "text", text }],
            isError: false,
            structuredContent: { result: text },
          },
        });
      } else {
        data = JSON.stringify({
          jsonrpc: "2.0",
          id: payload.id,
          result: {},
        });
      }
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(data),
      });
      res.end(data);
    });
  };
}

export class FakeServer {
  /**
   * @param {string} [mode] "clean", "flagged", "unauthorized", or
   *   "unparseable".
   * @param {string[]} [tools] Tool names the fake server exposes.
   */
  constructor(mode = "clean", tools = null) {
    this.state = new FakeState(mode, tools);
    this.server = http.createServer(makeHandler(this.state));
  }

  start() {
    return new Promise((resolve) => {
      this.server.listen(0, "127.0.0.1", () => {
        const { port } = this.server.address();
        resolve(`http://127.0.0.1:${port}/mcp`);
      });
    });
  }

  stop() {
    return new Promise((resolve) => {
      this.server.close(() => resolve());
    });
  }
}
