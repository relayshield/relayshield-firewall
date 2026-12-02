import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { EndpointError } from "../src/client.js";
import { VerdictParseError } from "../src/verdicts.js";
import { detectType, screen } from "../src/screen.js";
import { FakeServer } from "./fake-server.js";

describe("detectType", () => {
  it("detects http and https URLs", () => {
    assert.equal(detectType("https://example.com/mcp"), "url");
    assert.equal(detectType("http://example.com"), "url");
  });

  it("detects emails", () => {
    assert.equal(detectType("someone@example.com"), "email");
  });

  it("detects EVM wallet addresses", () => {
    assert.equal(
      detectType("0x742d35Cc6634C0532925a3b844Bc454e4438f44e"),
      "wallet"
    );
  });

  it("returns null for anything else", () => {
    assert.equal(detectType("not-a-target"), null);
    assert.equal(detectType("0x1234"), null);
    assert.equal(detectType("someone@localhost"), null);
  });
});

describe("screen against the fake server", () => {
  let url;
  let fake;

  before(async () => {
    fake = new FakeServer("clean");
    url = await fake.start();
  });

  after(async () => {
    await fake.stop();
  });

  it("screens a URL as a link and passes on [UNKNOWN]", async () => {
    const result = await screen("https://www.google.com", { endpoint: url });
    assert.equal(result.type, "url");
    assert.equal(result.tool, "check_link");
    assert.equal(result.passed, true);
    assert.equal(result.label, "unknown");
  });

  it("screens an MCP server URL with --type mcp-server", async () => {
    const result = await screen("https://example-mcp-server.com/mcp", {
      endpoint: url,
      screenType: "mcp-server",
    });
    assert.equal(result.type, "mcp-server");
    assert.equal(result.tool, "check_link");
    assert.equal(result.passed, true);
  });

  it("screens a wallet and passes on Risk: LOW", async () => {
    const result = await screen(
      "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      { endpoint: url }
    );
    assert.equal(result.type, "wallet");
    assert.equal(result.tool, "check_wallet");
    assert.equal(result.passed, true);
    assert.equal(result.label, "risk low");
  });

  it("screens an email and passes on zero breaches", async () => {
    const result = await screen("someone@example.com", { endpoint: url });
    assert.equal(result.type, "email");
    assert.equal(result.tool, "check_breach");
    assert.equal(result.passed, true);
    assert.equal(result.label, "0 breaches found");
  });

  it("throws when the type cannot be detected", async () => {
    await assert.rejects(screen("not-a-target", { endpoint: url }), (err) => {
      assert.match(err.message, /Could not tell what/);
      return true;
    });
  });
});

describe("screen against a flagged fake server", () => {
  let url;
  let fake;

  before(async () => {
    fake = new FakeServer("flagged");
    url = await fake.start();
  });

  after(async () => {
    await fake.stop();
  });

  it("flags a bad link", async () => {
    const result = await screen("https://bad.example.com", { endpoint: url });
    assert.equal(result.passed, false);
    assert.equal(result.label, "FLAGGED");
  });

  it("flags a risky wallet", async () => {
    const result = await screen(
      "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      { endpoint: url }
    );
    assert.equal(result.passed, false);
    assert.equal(result.label, "risk high");
  });

  it("flags an email found in breaches", async () => {
    const result = await screen("someone@example.com", { endpoint: url });
    assert.equal(result.passed, false);
    assert.equal(result.label, "3 breaches found");
  });
});

describe("screen error paths", () => {
  it("throws VerdictParseError on an unparseable result", async () => {
    const fake = new FakeServer("unparseable");
    const url = await fake.start();
    try {
      await assert.rejects(
        screen("https://www.google.com", { endpoint: url }),
        VerdictParseError
      );
    } finally {
      await fake.stop();
    }
  });

  it("throws EndpointError on an unauthorized endpoint", async () => {
    const fake = new FakeServer("unauthorized");
    const url = await fake.start();
    try {
      await assert.rejects(
        screen("https://www.google.com", { endpoint: url }),
        EndpointError
      );
    } finally {
      await fake.stop();
    }
  });
});
