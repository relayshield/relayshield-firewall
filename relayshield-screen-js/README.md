# relayshield-screen

Screen an MCP server, URL, wallet, or email against RelayShield live threat intel, and print a verdict. Free, open source, no runtime dependencies.

This tool screens and reports. It does not block, quarantine, or enforce anything, except the local quarantine check (`--quarantine`), which holds an unapproved MCP server before it is screened. The hosted RelayShield Firewall is what enforces server-side.


## Install

```bash
npm install -g relayshield-screen
```

Requires Node.js 18 or newer. No other dependencies. Or use it as a library:

```bash
npm install relayshield-screen
```

## Usage

```bash
relayshield-screen https://example-mcp-server.com/mcp --type mcp-server
relayshield-screen https://suspicious-link.example.com
relayshield-screen 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
relayshield-screen someone@example.com
```

The target type is auto-detected when you leave out `--type`: a URL is screened as a link, an address with `@` as an email breach check, a `0x` address as a wallet. Use `--type mcp-server` when the URL is an MCP server, so the output says so.

By default the CLI calls the keyless RelayShield free MCP server. No token and no account are needed for it. Point it at a different endpoint with `--endpoint` (or `RELAYSHIELD_ENDPOINT`), and pass a token with `--token` (or `RELAYSHIELD_TOKEN`) when the endpoint requires one. The demo tenant endpoint at `https://tnt-demo.proxy.relayshield.net/mcp` requires a token and returns HTTP 401 without one.

## Example output

A clean link:

```text
$ relayshield-screen https://www.google.com
URL: https://www.google.com (no flags found)
[UNKNOWN] https://www.google.com
Signals: IOC corpus=False | threat feeds=False | domain age=10667d
Note: no flags found means nothing is known against this target. It does not mean the target is safe.
```

A clean wallet:

```text
$ relayshield-screen 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
Wallet: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e (no flags found)
Address: 0x742d35cc6634c0532925a3b844bc454e4438f44e
Chain: evm | Risk: LOW
- No flags: nothing known against this address (verdict 'unknown', not 'safe').
Note: no flags found means nothing is known against this target. It does not mean the target is safe.
```

An email found in breaches:

```text
$ relayshield-screen test@example.com
Email: test@example.com (FLAGGED)
Email: test@example.com
Breaches found: 275
- Adobe (2013-10-04)
- Stratfor (2011-12-24)
- Yahoo (2012-07-11)
...
```

The best verdict the link check returns is `unknown`. Absence of evidence is not evidence of absence. This tool never calls a target safe.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Screened, no flags found. The verdict is unknown, not safe. |
| 1 | Flagged. The link matched the threat corpus, the wallet carries risk, or the email appeared in breaches. |
| 2 | The check did not run. The endpoint was unreachable, refused auth, timed out, or returned a result this tool could not parse. |
| 3 | Quarantined (only with `--quarantine`). The MCP server is new or its fingerprint changed, and it has not been approved. |

CI should fail the build on 1, 2, and 3. Code 2 means the check never ran, which is not a pass. Code 3 means a human has not approved the server yet.

## Library usage

```js
import { screen } from "relayshield-screen";

const result = await screen("https://www.google.com");
console.log(result.passed); // true when no flags were found
console.log(result.label); // "unknown"
console.log(result.detail); // full result text from the endpoint

const wallet = await screen("0x742d35Cc6634C0532925a3b844Bc454e4438f44e");
console.log(wallet.label); // "risk low"

const flagged = await screen("https://bad.example.com");
console.log(flagged.passed); // false
```

`screen()` accepts an options object: `{ screenType, endpoint, token, timeout }`. `screenType` is `"auto"`, `"mcp-server"`, `"url"`, `"wallet"`, or `"email"`. It throws `EndpointError` when the check did not run and `VerdictParseError` when the result cannot be parsed. The package also exports `MCPClient`, `QuarantineStore`, `computeFingerprint`, `detectType`, and the verdict parsers (`parseLinkResult`, `parseWalletResult`, `parseBreachResult`).

## Quarantine plus approve/deny

A new MCP server, or one whose fingerprint changed, is held in quarantine until a human approves it. The fingerprint is a SHA-256 over the server URL and the sorted list of tools the server exposes. A server that gains, loses, or renames a tool changes fingerprint and goes back to quarantine.

```bash
# First run: the server is new, so it is quarantined (exit 3).
relayshield-screen https://example-mcp-server.com/mcp --type mcp-server --quarantine

# Approve it after reviewing it, then screen it again.
relayshield-screen https://example-mcp-server.com/mcp --type mcp-server --approve
relayshield-screen https://example-mcp-server.com/mcp --type mcp-server --quarantine
```

State lives in `~/.relayshield-screen/state.json` (override with `--state-file` or `RELAYSHIELD_SCREEN_STATE_FILE`). Nothing leaves the machine. The fingerprint is identical to the one the Python `relayshield-screen` CLI computes for the same input, so an approval recorded by one CLI is recognised by the other.

## Go further

Screening reports a verdict. Enforcement is the hosted RelayShield Firewall: it screens MCP servers before your agent connects, and blocks or quarantines them at the tool call as policy dictates. Firewall is $49/month direct, or $109/month bundled with the Agent Verifiers. See https://github.com/relayshield/relayshield-firewall.

## Notes

- The MCP transport is a minimal JSON-RPC client over `fetch`, a direct mirror of the Python CLI client, which is standard library only and verified live against the free endpoint. It is deliberately not built on `@modelcontextprotocol/sdk`: the client only needs three JSON-RPC methods, and the SDK would add many transitive dependencies for that. Swapping the transport for the SDK later is a contained change to `src/client.js`.
- The free endpoint can be slow to wake (cold start). If a check times out, run it again or raise `--timeout`.
- The Python CLI is also available: `pip install relayshield-screen`. Same verdicts, same exit codes, same fingerprint.

## License

MIT. See LICENSE.
