/**
 * relayshield-screen: screen an MCP server, URL, wallet, or email
 * against RelayShield live threat intel.
 *
 * Free, open source, no runtime dependencies. Calls a RelayShield
 * MCP endpoint (streamable HTTP, JSON-RPC) and returns a verdict.
 *
 * This tool screens and reports. It does not block, quarantine, or
 * enforce anything. The hosted RelayShield Firewall is what
 * enforces.
 */

export {
  DEFAULT_ENDPOINT,
  DEFAULT_TIMEOUT,
  EndpointError,
  MCPClient,
} from "./client.js";
export {
  SCREENS,
  SCREEN_TYPES,
  detectType,
  fetchFingerprint,
  screen,
} from "./screen.js";
export {
  DEFAULT_STATE_FILE,
  QuarantineStore,
  computeFingerprint,
} from "./quarantine.js";
export {
  Verdict,
  VerdictParseError,
  parseBreachResult,
  parseLinkResult,
  parseWalletResult,
} from "./verdicts.js";

export const VERSION = "0.1.0";
