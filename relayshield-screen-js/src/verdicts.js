/**
 * Verdict parsing for the RelayShield screening tools.
 *
 * The endpoint returns plain-text results. This module turns that
 * text into a pass or flag decision, so the CLI can exit non-zero on
 * a bad verdict and CI can fail the build.
 *
 * Verdict vocabulary, verified against the live free endpoint:
 * - check_link returns "[FLAGGED] <url>" or "[UNKNOWN] <url>".
 *   The best verdict this check returns is unknown: absence of
 *   evidence is not evidence of absence. This module never calls a
 *   target safe.
 * - check_wallet returns "Risk: CRITICAL, HIGH, MEDIUM, LOW, or
 *   unknown". LOW means no flags were found, not that the wallet is
 *   safe.
 * - check_breach returns "Breaches found: N" followed by the named
 *   sources. Any count above zero is a flag.
 */

export class Verdict {
  /**
   * @param {boolean} passed True when no flags were found.
   * @param {string} label Short verdict label.
   * @param {string} detail Full result text from the endpoint.
   */
  constructor(passed, label, detail) {
    this.passed = passed;
    this.label = label;
    this.detail = detail;
  }
}

export class VerdictParseError extends Error {
  constructor(message) {
    super(message);
    this.name = "VerdictParseError";
  }
}

/**
 * Parse a check_link result. FLAGGED fails, UNKNOWN passes.
 *
 * @param {string} text Result text from the endpoint.
 * @returns {Verdict}
 */
export function parseLinkResult(text) {
  const match = text.match(/\[(FLAGGED|UNKNOWN)\]/i);
  if (match) {
    const flagged = match[1].toUpperCase() === "FLAGGED";
    return new Verdict(!flagged, flagged ? "FLAGGED" : "unknown", text.trim());
  }
  if (/\bflagged\b/i.test(text)) {
    return new Verdict(false, "FLAGGED", text.trim());
  }
  throw new VerdictParseError(
    "Could not find a FLAGGED or UNKNOWN verdict in the link result."
  );
}

/**
 * Parse a check_wallet result. MEDIUM and above fails, LOW passes.
 *
 * @param {string} text Result text from the endpoint.
 * @returns {Verdict}
 */
export function parseWalletResult(text) {
  const match = text.match(/Risk:\s*(CRITICAL|HIGH|MEDIUM|LOW|unknown)/i);
  if (!match) {
    throw new VerdictParseError(
      "Could not find a Risk level in the wallet result."
    );
  }
  const risk = match[1].toUpperCase();
  const bad = risk === "CRITICAL" || risk === "HIGH" || risk === "MEDIUM";
  return new Verdict(!bad, `risk ${risk.toLowerCase()}`, text.trim());
}

/**
 * Parse a check_breach result. Any breach found fails.
 *
 * @param {string} text Result text from the endpoint.
 * @returns {Verdict}
 */
export function parseBreachResult(text) {
  const match = text.match(/Breaches found:\s*(\d+)/i);
  if (!match) {
    throw new VerdictParseError(
      "Could not find a breach count in the breach result."
    );
  }
  const count = parseInt(match[1], 10);
  const label = `${count} breach${count === 1 ? "" : "es"} found`;
  return new Verdict(count === 0, label, text.trim());
}
