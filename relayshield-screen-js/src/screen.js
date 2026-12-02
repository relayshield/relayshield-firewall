/**
 * Screen orchestration: pick the check tool for a target, call it
 * on a RelayShield MCP endpoint, and parse the verdict.
 *
 * What each screen type calls on the endpoint. An MCP server URL is
 * screened with check_link: the server URL is checked against the
 * threat corpus for phishing, malware, and scam abuse, and its
 * domain age is reported. There is no typosquat or registration-age
 * check on the free endpoint, so this tool does not claim one.
 */

import {
  DEFAULT_ENDPOINT,
  DEFAULT_TIMEOUT,
  EndpointError,
  MCPClient,
} from "./client.js";
import { computeFingerprint } from "./quarantine.js";
import {
  VerdictParseError,
  parseBreachResult,
  parseLinkResult,
  parseWalletResult,
} from "./verdicts.js";

export { DEFAULT_ENDPOINT, DEFAULT_TIMEOUT, EndpointError, VerdictParseError };

const EVM_WALLET_RE = /^0x[0-9a-fA-F]{40}$/;

export const SCREENS = {
  "mcp-server": {
    tool: "check_link",
    args: (target) => ({ url: target }),
    parse: parseLinkResult,
    label: "MCP server",
  },
  url: {
    tool: "check_link",
    args: (target) => ({ url: target }),
    parse: parseLinkResult,
    label: "URL",
  },
  wallet: {
    tool: "check_wallet",
    args: (target) => ({ address: target }),
    parse: parseWalletResult,
    label: "Wallet",
  },
  email: {
    tool: "check_breach",
    args: (target) => ({ email: target }),
    parse: parseBreachResult,
    label: "Email",
  },
};

export const SCREEN_TYPES = ["auto", "mcp-server", "url", "wallet", "email"];

/**
 * Guess the screen type from the target string.
 *
 * @param {string} target Target to screen.
 * @returns {string|null} "url", "email", "wallet", or null when the
 *   type cannot be guessed.
 */
export function detectType(target) {
  if (target.startsWith("http://") || target.startsWith("https://")) {
    return "url";
  }
  if (target.includes("@") && target.split("@").at(-1).includes(".")) {
    return "email";
  }
  if (EVM_WALLET_RE.test(target)) {
    return "wallet";
  }
  return null;
}

/**
 * Fingerprint an MCP server: its URL plus its exposed tool list.
 *
 * Talks to the target server directly with tools/list. When the
 * server does not answer, the fingerprint covers the URL alone, and
 * a server that later starts answering changes fingerprint.
 *
 * @returns {Promise<{fingerprint: string, tools: string[]|null}>}
 */
export async function fetchFingerprint(target, timeout = DEFAULT_TIMEOUT) {
  const probe = new MCPClient({ endpoint: target, timeout });
  try {
    await probe.initialize();
    const tools = await probe.listTools();
    return { fingerprint: computeFingerprint(target, tools), tools };
  } catch (err) {
    if (err instanceof EndpointError) {
      return { fingerprint: computeFingerprint(target, null), tools: null };
    }
    throw err;
  }
}

/**
 * Screen one target against a RelayShield MCP endpoint.
 *
 * @param {string} target MCP server URL, URL, wallet address, or
 *   email address to screen.
 * @param {object} [options]
 * @param {string} [options.screenType] "auto", "mcp-server", "url",
 *   "wallet", or "email". Default "auto".
 * @param {string} [options.endpoint] RelayShield MCP endpoint URL.
 * @param {string} [options.token] Bearer token for the endpoint.
 * @param {number} [options.timeout] Seconds to wait for a response.
 * @returns {Promise<object>} { target, type, tool, endpoint, passed,
 *   label, detail }.
 * @throws {EndpointError} When the check did not run.
 * @throws {VerdictParseError} When the result cannot be parsed.
 */
export async function screen(
  target,
  {
    screenType = "auto",
    endpoint = DEFAULT_ENDPOINT,
    token = null,
    timeout = DEFAULT_TIMEOUT,
  } = {}
) {
  let type = screenType;
  if (type === "auto") {
    type = detectType(target);
    if (type === null) {
      throw new Error(
        `Could not tell what ${JSON.stringify(target)} is. Pass --type mcp-server, --type url, --type wallet, or --type email.`
      );
    }
  }
  const entry = SCREENS[type];
  if (!entry) {
    throw new Error(`Unknown screen type: ${type}`);
  }
  const client = new MCPClient({ endpoint, token, timeout });
  await client.initialize();
  const resultText = await client.callTool(entry.tool, entry.args(target));
  const verdict = entry.parse(resultText);
  return {
    target,
    type,
    tool: entry.tool,
    endpoint,
    passed: verdict.passed,
    label: verdict.label,
    detail: verdict.detail,
  };
}
