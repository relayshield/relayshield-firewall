import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { FakeServer } from "./fake-server.js";

const BIN = fileURLToPath(new URL("../bin/relayshield-screen.js", import.meta.url));

function runCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

describe("CLI basics", () => {
  it("prints output when started through a symlink, as npm and npx do", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-link-"));
    const link = path.join(dir, "relayshield-screen");
    fs.symlinkSync(BIN, link);
    const { code, stdout } = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [link, "--version"]);
      let out = "";
      child.stdout.on("data", (chunk) => {
        out += chunk;
      });
      child.on("error", reject);
      child.on("close", (c) => resolve({ code: c, stdout: out }));
    });
    assert.equal(code, 0);
    assert.match(stdout, /^relayshield-screen /);
  });

  it("--version prints the version and exits 0", async () => {
    const { code, stdout } = await runCli(["--version"]);
    assert.equal(code, 0);
    assert.match(stdout, /^relayshield-screen 0\.1\.1/);
  });

  it("--help prints usage and exits 0", async () => {
    const { code, stdout } = await runCli(["--help"]);
    assert.equal(code, 0);
    assert.match(stdout, /Usage: relayshield-screen/);
    assert.match(stdout, /Exit codes/);
  });

  it("exits 2 with no target", async () => {
    const { code, stderr } = await runCli([]);
    assert.equal(code, 2);
    assert.match(stderr, /Missing target/);
  });

  it("exits 2 on an unknown option", async () => {
    const { code, stderr } = await runCli(["https://example.com", "--nope"]);
    assert.equal(code, 2);
    assert.match(stderr, /Unknown option/);
  });

  it("exits 2 when the target type cannot be detected", async () => {
    const { code, stderr } = await runCli(["not-a-target"]);
    assert.equal(code, 2);
    assert.match(stderr, /Could not tell what/);
  });
});

describe("CLI against the fake server", () => {
  let url;
  let fake;

  before(async () => {
    fake = new FakeServer("clean");
    url = await fake.start();
  });

  after(async () => {
    await fake.stop();
  });

  it("exits 0 and reports no flags found for a clean URL", async () => {
    const { code, stdout } = await runCli([
      "https://www.google.com",
      "--endpoint",
      url,
    ]);
    assert.equal(code, 0);
    assert.match(stdout, /URL: https:\/\/www\.google\.com \(no flags found\)/);
    assert.match(stdout, /does not mean the target is safe/);
  });

  it("exits 0 with --json and prints one JSON object", async () => {
    const { code, stdout } = await runCli([
      "https://www.google.com",
      "--endpoint",
      url,
      "--json",
    ]);
    assert.equal(code, 0);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.verdict, "pass");
    assert.equal(parsed.type, "url");
    assert.equal(parsed.tool, "check_link");
    assert.equal(parsed.label, "unknown");
  });

  it("exits 2 when the endpoint is unreachable", async () => {
    const { code, stderr } = await runCli([
      "https://www.google.com",
      "--endpoint",
      "http://127.0.0.1:1/mcp",
      "--timeout",
      "2",
    ]);
    assert.equal(code, 2);
    assert.match(stderr, /^error:/m);
  });
});

describe("CLI against a flagged fake server", () => {
  let url;
  let fake;

  before(async () => {
    fake = new FakeServer("flagged");
    url = await fake.start();
  });

  after(async () => {
    await fake.stop();
  });

  it("exits 1 and reports FLAGGED for a bad URL", async () => {
    const { code, stdout } = await runCli([
      "https://bad.example.com",
      "--endpoint",
      url,
    ]);
    assert.equal(code, 1);
    assert.match(stdout, /FLAGGED/);
  });

  it("exits 1 with --json and verdict flag", async () => {
    const { code, stdout } = await runCli([
      "https://bad.example.com",
      "--endpoint",
      url,
      "--json",
    ]);
    assert.equal(code, 1);
    assert.equal(JSON.parse(stdout).verdict, "flag");
  });

  it("refuses to approve a flagged server", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-screen-"));
    const state = path.join(dir, "state.json");
    const { code, stderr } = await runCli(
      [
        "https://bad.example.com",
        "--type",
        "mcp-server",
        "--endpoint",
        url,
        "--approve",
        "--state-file",
        state,
      ],
      {}
    );
    assert.equal(code, 1);
    assert.match(stderr, /Not approved/);
  });
});

describe("CLI quarantine flow", () => {
  let url;
  let fake;
  let state;

  before(async () => {
    fake = new FakeServer("clean");
    url = await fake.start();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-screen-"));
    state = path.join(dir, "state.json");
  });

  after(async () => {
    await fake.stop();
  });

  // The fingerprint probe talks to the target server itself, so the
  // target must be the fake server (under a distinct path per test)
  // for tools/list to answer and for the fingerprint to change.
  function targetFor(name) {
    return `${url.replace(/\/mcp$/, "")}/${name}`;
  }

  it("quarantines a new server with exit 3, then approves it", async () => {
    const target = targetFor("server-a");
    const first = await runCli([
      target,
      "--type",
      "mcp-server",
      "--endpoint",
      url,
      "--quarantine",
      "--state-file",
      state,
    ]);
    assert.equal(first.code, 3);
    assert.match(first.stdout, /QUARANTINED: .* has never been seen before/);

    const approved = await runCli([
      target,
      "--type",
      "mcp-server",
      "--endpoint",
      url,
      "--approve",
      "--state-file",
      state,
    ]);
    assert.equal(approved.code, 0);
    assert.match(approved.stdout, /Approved: fingerprint/);

    const again = await runCli([
      target,
      "--type",
      "mcp-server",
      "--endpoint",
      url,
      "--quarantine",
      "--state-file",
      state,
    ]);
    assert.equal(again.code, 0);
    assert.match(again.stdout, /no flags found/);
  });

  it("quarantines again when the server's tool list changes", async () => {
    const target = targetFor("server-b");
    await runCli([
      target,
      "--type",
      "mcp-server",
      "--endpoint",
      url,
      "--approve",
      "--state-file",
      state,
    ]);
    // The server gains a tool, so its fingerprint changes.
    fake.state.tools = ["check_link", "check_wallet", "check_email"];
    const quarantined = await runCli([
      target,
      "--type",
      "mcp-server",
      "--endpoint",
      url,
      "--quarantine",
      "--state-file",
      state,
    ]);
    assert.equal(quarantined.code, 3);
    assert.match(quarantined.stdout, /changed since it was approved/);
  });
});
