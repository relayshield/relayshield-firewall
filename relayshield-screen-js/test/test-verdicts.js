import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  VerdictParseError,
  parseBreachResult,
  parseLinkResult,
  parseWalletResult,
} from "../src/verdicts.js";

describe("parseLinkResult", () => {
  it("passes on [UNKNOWN]", () => {
    const v = parseLinkResult(
      "[UNKNOWN] https://www.google.com\nSignals: IOC corpus=False"
    );
    assert.equal(v.passed, true);
    assert.equal(v.label, "unknown");
  });

  it("flags on [FLAGGED]", () => {
    const v = parseLinkResult(
      "[FLAGGED] https://bad.example.com\nSignals: IOC corpus=True"
    );
    assert.equal(v.passed, false);
    assert.equal(v.label, "FLAGGED");
  });

  it("matches the verdict marker case-insensitively", () => {
    const v = parseLinkResult("[flagged] https://bad.example.com");
    assert.equal(v.passed, false);
  });

  it("flags on a bare flagged word when no marker is present", () => {
    const v = parseLinkResult("This link was flagged by the corpus.");
    assert.equal(v.passed, false);
    assert.equal(v.label, "FLAGGED");
  });

  it("throws VerdictParseError when no verdict is present", () => {
    assert.throws(
      () => parseLinkResult("a result with no verdict in it"),
      VerdictParseError
    );
  });
});

describe("parseWalletResult", () => {
  for (const risk of ["CRITICAL", "HIGH", "MEDIUM"]) {
    it(`flags on Risk: ${risk}`, () => {
      const v = parseWalletResult(`Chain: evm | Risk: ${risk}\n- Scam.`);
      assert.equal(v.passed, false);
      assert.equal(v.label, `risk ${risk.toLowerCase()}`);
    });
  }

  it("passes on Risk: LOW", () => {
    const v = parseWalletResult("Chain: evm | Risk: LOW\n- No flags.");
    assert.equal(v.passed, true);
    assert.equal(v.label, "risk low");
  });

  it("passes on Risk: unknown", () => {
    const v = parseWalletResult("Chain: evm | Risk: unknown");
    assert.equal(v.passed, true);
  });

  it("throws VerdictParseError when no Risk level is present", () => {
    assert.throws(
      () => parseWalletResult("no risk level here"),
      VerdictParseError
    );
  });
});

describe("parseBreachResult", () => {
  it("passes when zero breaches are found", () => {
    const v = parseBreachResult("Breaches found: 0");
    assert.equal(v.passed, true);
    assert.equal(v.label, "0 breaches found");
  });

  it("flags when one breach is found", () => {
    const v = parseBreachResult("Breaches found: 1\n- Adobe (2013-10-04)");
    assert.equal(v.passed, false);
    assert.equal(v.label, "1 breach found");
  });

  it("flags when several breaches are found", () => {
    const v = parseBreachResult("Breaches found: 3\n- Adobe (2013-10-04)");
    assert.equal(v.passed, false);
    assert.equal(v.label, "3 breaches found");
  });

  it("throws VerdictParseError when no breach count is present", () => {
    assert.throws(
      () => parseBreachResult("no count here"),
      VerdictParseError
    );
  });
});
