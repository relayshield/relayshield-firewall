import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  QuarantineStore,
  computeFingerprint,
} from "../src/quarantine.js";

const URL = "https://example-mcp-server.com/mcp";

describe("computeFingerprint", () => {
  it("is deterministic for the same input", () => {
    assert.equal(
      computeFingerprint(URL, ["check_link", "check_wallet"]),
      computeFingerprint(URL, ["check_wallet", "check_link"])
    );
  });

  it("changes when the tool list changes", () => {
    assert.notEqual(
      computeFingerprint(URL, ["check_link"]),
      computeFingerprint(URL, ["check_link", "check_wallet"])
    );
  });

  it("changes when the URL changes", () => {
    assert.notEqual(
      computeFingerprint(URL, ["check_link"]),
      computeFingerprint("https://other.example.com/mcp", ["check_link"])
    );
  });

  it("matches the Python relayshield-screen fingerprint for a URL alone", () => {
    // Vector computed from the Python implementation:
    // relayshield_screen.quarantine.compute_fingerprint(url, None).
    assert.equal(
      computeFingerprint(URL, null),
      "2f1faf045bbdd33b00c90287b52af297dab72baf46778b36bfe7e66139fabe89"
    );
  });

  it("matches the Python fingerprint for a tool list", () => {
    // Vector computed from the Python implementation with
    // tools ["check_wallet", "check_link"] (order does not matter).
    assert.equal(
      computeFingerprint(URL, ["check_wallet", "check_link"]),
      "4c780a4a3a35e9d040a2ac5840ad9507aad5d4559fc6d970ac31cf861b9324d0"
    );
  });

  it("matches the Python fingerprint for an empty tool list", () => {
    assert.equal(
      computeFingerprint(URL, []),
      "17661600ecc315086e4ec80622ae0992a5bf57add2c13a00d0e33154fb420bbb"
    );
  });
});

describe("QuarantineStore", () => {
  function tmpState() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-screen-"));
    return path.join(dir, "state.json");
  }

  it("reports new for an unseen server", () => {
    const store = new QuarantineStore(tmpState());
    const { status, record } = store.check(URL, "abc");
    assert.equal(status, "new");
    assert.equal(record, null);
  });

  it("reports approved after approve, and persists across instances", () => {
    const file = tmpState();
    const fp = computeFingerprint(URL, ["check_link"]);
    const store = new QuarantineStore(file);
    store.approve(URL, fp);
    const reopened = new QuarantineStore(file);
    assert.equal(reopened.check(URL, fp).status, "approved");
  });

  it("reports changed when the fingerprint differs", () => {
    const file = tmpState();
    const store = new QuarantineStore(file);
    store.approve(URL, computeFingerprint(URL, ["check_link"]));
    const { status } = store.check(
      URL,
      computeFingerprint(URL, ["check_link", "check_wallet"])
    );
    assert.equal(status, "changed");
  });

  it("records a seen server as quarantined, not approved", () => {
    const file = tmpState();
    const store = new QuarantineStore(file);
    const fp = computeFingerprint(URL, ["check_link"]);
    store.recordSeen(URL, fp);
    const reopened = new QuarantineStore(file);
    // Same fingerprint but never approved: still not approved.
    assert.notEqual(reopened.check(URL, fp).status, "approved");
  });

  it("starts empty when the state file is corrupt", () => {
    const file = tmpState();
    fs.writeFileSync(file, "{not json", "utf8");
    const store = new QuarantineStore(file);
    assert.equal(store.check(URL, "abc").status, "new");
  });
});
