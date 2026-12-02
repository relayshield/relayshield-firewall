import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { EndpointError, MCPClient } from "../src/client.js";
import { FakeServer } from "./fake-server.js";

describe("MCPClient against the fake server", () => {
  let url;
  let fake;

  before(async () => {
    fake = new FakeServer("clean");
    url = await fake.start();
  });

  after(async () => {
    await fake.stop();
  });

  it("initializes and lists tools", async () => {
    const client = new MCPClient({ endpoint: url });
    await client.initialize();
    const tools = await client.listTools();
    assert.deepEqual(tools, ["check_link", "check_wallet"]);
  });

  it("calls check_link and returns the result text", async () => {
    const client = new MCPClient({ endpoint: url });
    await client.initialize();
    const text = await client.callTool("check_link", {
      url: "https://www.google.com",
    });
    assert.match(text, /\[UNKNOWN\]/);
  });

  it("calls check_wallet and returns the result text", async () => {
    const client = new MCPClient({ endpoint: url });
    await client.initialize();
    const text = await client.callTool("check_wallet", {
      address: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
    });
    assert.match(text, /Risk: LOW/);
  });

  it("calls check_breach and returns the result text", async () => {
    const client = new MCPClient({ endpoint: url });
    await client.initialize();
    const text = await client.callTool("check_breach", {
      email: "someone@example.com",
    });
    assert.match(text, /Breaches found: 0/);
  });
});

describe("MCPClient error handling", () => {
  it("raises EndpointError with a 401 hint on an unauthorized server", async () => {
    const fake = new FakeServer("unauthorized");
    const url = await fake.start();
    try {
      const client = new MCPClient({ endpoint: url });
      await assert.rejects(client.initialize(), EndpointError);
      try {
        await client.initialize();
      } catch (err) {
        assert.match(err.message, /HTTP 401/);
        assert.match(err.hint, /token/);
      }
    } finally {
      await fake.stop();
    }
  });

  it("raises EndpointError when the endpoint is unreachable", async () => {
    const client = new MCPClient({
      endpoint: "http://127.0.0.1:1/mcp",
      timeout: 2,
    });
    await assert.rejects(client.initialize(), (err) => {
      assert.ok(err instanceof EndpointError);
      assert.match(err.message, /Network error|did not answer/);
      return true;
    });
  });

  it("parses an SSE stream of data: frames", async () => {
    const { parseResponseBody } = await import("../src/client.js");
    const sse =
      "event: message\ndata: {\"jsonrpc\": \"2.0\", \"id\": 1, \"result\": {\"ok\": true}}\n\n";
    const payload = parseResponseBody(sse);
    assert.deepEqual(payload.result, { ok: true });
  });

  it("rejects a response that is not JSON", async () => {
    const { parseResponseBody } = await import("../src/client.js");
    assert.throws(
      () => parseResponseBody("<html>not json</html>"),
      EndpointError
    );
  });
});
