#!/usr/bin/env node
/**
 * relayshield-screen command line interface.
 *
 * Screen an MCP server URL, a URL, a wallet address, or an email
 * address against RelayShield live threat intel, and print a
 * verdict.
 *
 * Exit codes:
 * - 0: screened, no flags found. The verdict is unknown, not safe.
 * - 1: flagged. The target matched the threat corpus, carries
 *   wallet risk, or appeared in breaches. CI should fail the build.
 * - 2: the check did not run. The endpoint was unreachable, refused
 *   auth, timed out, or returned a result we could not parse. CI
 *   should treat this as a failed check, not a pass.
 * - 3: quarantined. With --quarantine, the MCP server is new or its
 *   fingerprint changed, and it has not been approved. Approve it
 *   with --approve, then screen it again.
 *
 * This tool screens and reports. It does not enforce anything
 * except the local quarantine check (--quarantine), which holds an
 * unapproved MCP server before it is screened. The hosted
 * RelayShield Firewall is what enforces server-side.
 */

import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import {
  DEFAULT_ENDPOINT,
  DEFAULT_STATE_FILE,
  DEFAULT_TIMEOUT,
  EndpointError,
  QuarantineStore,
  SCREENS,
  VERSION,
  VerdictParseError,
  detectType,
  fetchFingerprint,
  screen,
} from "../src/index.js";

const SCREEN_TYPES = ["auto", "mcp-server", "url", "wallet", "email"];

const USAGE = `Usage: relayshield-screen <target> [options]

Screen an MCP server, URL, wallet, or email against RelayShield
live threat intel. Prints a verdict and exits non-zero when the
verdict is bad, so CI can fail the build.

Options:
  --type <type>        What the target is: auto, mcp-server, url,
                       wallet, email. Default auto: a URL is screened
                       as a link, an address with @ as an email breach
                       check, a 0x address as a wallet.
  --endpoint <url>     RelayShield MCP endpoint URL. Default:
                       ${DEFAULT_ENDPOINT}
                       Override with RELAYSHIELD_ENDPOINT.
  --token <token>      RelayShield token for the endpoint. Also read
                       from RELAYSHIELD_TOKEN. The free endpoint
                       needs no token.
  --timeout <seconds>  Seconds to wait for the endpoint.
                       Default: ${DEFAULT_TIMEOUT}.
  --json               Print the verdict as a single JSON object
                       instead of human-readable text.
  --quarantine         MCP servers only: hold a new server, or one
                       whose fingerprint changed, in quarantine and
                       exit 3 until it is approved with --approve.
  --approve            MCP servers only: screen the server, and if
                       it is not flagged, record its fingerprint as
                       approved. Refuses to approve a flagged server.
  --state-file <path>  Path to the local quarantine state file.
                       Default: ~/.relayshield-screen/state.json.
                       Also read from RELAYSHIELD_SCREEN_STATE_FILE.
  --version            Print the version and exit.
  --help               Print this help and exit.

Exit codes: 0 means no flags found, 1 means flagged, 2 means the
check did not run, 3 means quarantined. A verdict of unknown means
nothing is known against the target. It does not mean the target
is safe.`;

function fail(message, hint = null) {
  process.stderr.write(`error: ${message}\n`);
  if (hint) {
    process.stderr.write(`hint: ${hint}\n`);
  }
  return 2;
}

function parseArgs(argv) {
  const args = {
    target: null,
    screenType: "auto",
    endpoint:
      process.env.RELAYSHIELD_ENDPOINT ?? DEFAULT_ENDPOINT,
    token: process.env.RELAYSHIELD_TOKEN ?? null,
    timeout: DEFAULT_TIMEOUT,
    json: false,
    quarantine: false,
    approve: false,
    stateFile:
      process.env.RELAYSHIELD_SCREEN_STATE_FILE ?? null,
    version: false,
    help: false,
  };
  const flagsWithValue = new Map([
    ["--type", "screenType"],
    ["--endpoint", "endpoint"],
    ["--token", "token"],
    ["--timeout", "timeout"],
    ["--state-file", "stateFile"],
  ]);
  const flagsBoolean = new Set([
    "--json",
    "--quarantine",
    "--approve",
    "--version",
    "--help",
  ]);
  const positionals = [];
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    let name = arg;
    let value = null;
    const eq = arg.indexOf("=");
    if (eq !== -1 && arg.startsWith("--")) {
      name = arg.slice(0, eq);
      value = arg.slice(eq + 1);
    }
    if (flagsWithValue.has(name)) {
      if (value === null) {
        i += 1;
        if (i >= argv.length) {
          return { error: `${name} needs a value.` };
        }
        value = argv[i];
      }
      const key = flagsWithValue.get(name);
      if (key === "timeout") {
        const n = Number(value);
        if (!Number.isInteger(n) || n <= 0) {
          return { error: `--timeout needs a positive whole number, got ${JSON.stringify(value)}.` };
        }
        args.timeout = n;
      } else if (key === "screenType") {
        if (!SCREEN_TYPES.includes(value)) {
          return {
            error: `--type must be one of ${SCREEN_TYPES.join(", ")}, got ${JSON.stringify(value)}.`,
          };
        }
        args.screenType = value;
      } else {
        args[key] = value;
      }
    } else if (flagsBoolean.has(name)) {
      if (value !== null) {
        return { error: `${name} takes no value.` };
      }
      if (name === "--json") args.json = true;
      if (name === "--quarantine") args.quarantine = true;
      if (name === "--approve") args.approve = true;
      if (name === "--version") args.version = true;
      if (name === "--help") args.help = true;
    } else if (name.startsWith("-") && name !== "-") {
      return { error: `Unknown option: ${name}. Run with --help.` };
    } else {
      positionals.push(arg);
    }
    i += 1;
  }
  if (positionals.length > 1) {
    return { error: `Expected one target, got ${positionals.length}.` };
  }
  args.target = positionals[0] ?? null;
  return { args };
}

export async function main(argv = process.argv.slice(2)) {
  const parsed = parseArgs(argv);
  if (parsed.error) {
    return fail(parsed.error);
  }
  const args = parsed.args;

  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (args.version) {
    process.stdout.write(`relayshield-screen ${VERSION}\n`);
    return 0;
  }
  if (args.target === null) {
    return fail("Missing target. Run with --help.");
  }

  let screenType = args.screenType;
  if (screenType === "auto") {
    screenType = detectType(args.target);
    if (screenType === null) {
      return fail(
        `Could not tell what ${JSON.stringify(args.target)} is. Pass --type mcp-server, --type url, --type wallet, or --type email.`
      );
    }
  }

  if (args.approve && screenType !== "mcp-server") {
    return fail("--approve only applies to MCP servers. Pass --type mcp-server.");
  }
  if (args.quarantine && screenType !== "mcp-server") {
    process.stderr.write(
      "note: --quarantine only applies to MCP servers; screening this target without a quarantine check.\n"
    );
  }

  let store = null;
  let fingerprint = null;
  if (screenType === "mcp-server" && (args.quarantine || args.approve)) {
    const probed = await fetchFingerprint(args.target, args.timeout);
    fingerprint = probed.fingerprint;
    store = new QuarantineStore(args.stateFile ?? DEFAULT_STATE_FILE);
  }

  if (args.quarantine && screenType === "mcp-server") {
    const { status } = store.check(args.target, fingerprint);
    if (status !== "approved") {
      store.recordSeen(args.target, fingerprint);
      if (args.json) {
        process.stdout.write(
          `${JSON.stringify({
            target: args.target,
            type: screenType,
            quarantine: status,
            fingerprint,
          })}\n`
        );
      } else {
        if (status === "new") {
          process.stdout.write(
            `QUARANTINED: ${args.target} has never been seen before.\n`
          );
        } else {
          process.stdout.write(
            `QUARANTINED: ${args.target} changed since it was approved (fingerprint ${fingerprint.slice(0, 12)}).\n`
          );
        }
        process.stdout.write(
          "Run with --approve to approve this server, then screen it again.\n"
        );
      }
      return 3;
    }
    store.save();
  }

  const entry = SCREENS[screenType];
  let result;
  try {
    result = await screen(args.target, {
      screenType,
      endpoint: args.endpoint,
      token: args.token,
      timeout: args.timeout,
    });
  } catch (err) {
    if (err instanceof EndpointError) {
      return fail(err.message, err.hint);
    }
    if (err instanceof VerdictParseError) {
      return fail(
        err.message,
        "The endpoint answered, but the result was not in a form this tool understands. The check did not run."
      );
    }
    throw err;
  }

  if (args.json) {
    process.stdout.write(
      `${JSON.stringify({
        target: result.target,
        type: result.type,
        tool: result.tool,
        endpoint: result.endpoint,
        verdict: result.passed ? "pass" : "flag",
        label: result.label,
        detail: result.detail,
      })}\n`
    );
  } else {
    const status = result.passed ? "no flags found" : "FLAGGED";
    process.stdout.write(`${entry.label}: ${result.target} (${status})\n`);
    process.stdout.write(`${result.detail}\n`);
    if (result.passed) {
      process.stdout.write(
        "Note: no flags found means nothing is known against this target. It does not mean the target is safe.\n"
      );
    }
  }

  if (args.approve) {
    if (!result.passed) {
      process.stderr.write(
        "Not approved: the server was flagged, so its fingerprint was not recorded.\n"
      );
      return 1;
    }
    store.approve(args.target, fingerprint);
    const line = `Approved: fingerprint ${fingerprint.slice(0, 12)} recorded.\n`;
    if (args.json) {
      process.stderr.write(line);
    } else {
      process.stdout.write(line);
    }
  }

  return result.passed ? 0 : 1;
}

// Run as a CLI when executed directly, not when imported.
// npm and npx start the CLI through a symlink in node_modules/.bin, and the
// module loader resolves that symlink, so the two paths must be compared
// after realpath or main() never runs and the command exits 0 in silence.
const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return false;
  }
})();
if (isMain) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`error: ${err.message}\n`);
      process.exitCode = 2;
    });
}
