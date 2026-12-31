# Changelog

All notable changes to this repo are documented here. The format follows
Keep a Changelog. Dates are UTC.

## Unreleased

### Added

- README comparison table, "Screening, sandboxing, and allowlists", explaining how pre-connect screening differs from static review, runtime sandboxing, and allowlists, and why the layers complement each other.
- Cline install instructions (`llms-install.md`): one remote-server entry for Cline MCP settings pointing at the keyless free endpoint, with verify and troubleshooting steps. No local build and no API key for the free endpoint.
- MCP Registry publish workflow (`.github/workflows/publish-mcp.yml`): manual dispatch only, validates `server.json`, authenticates with GitHub OIDC, and publishes to the MCP Registry.

### Changed

- MCP Registry metadata (`server.json`) is now version 0.3.1 and the remote endpoint points at the Hugging Face free server, `https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp`, instead of the demo proxy endpoint.
- `relayshield-screen` package version bumped to 0.2.0 in the JavaScript and Python package metadata, matching the v0.2.0 release.
- README GitHub Action example now uses the published Marketplace action `relayshield/relayshield-screen-action@v1` instead of the in-repo path.

### Added

- Delegated Verification receipts live, 2026-12-16: production `POST /v1/delegation/receipt` issues a signed, hash-only receipt binding merchant, ceiling, item class, expiry, and tool identity/version/manifest hash, with sequence and hash-chain fields. Included in the Firewall + Verifiers bundle, $0.10 pay-as-you-go standalone. SCITT-aligned fields, not SCITT compliant. Canonical: https://blog.relayshield.net/2026-12-16-delegated-verification-receipts-live

## 0.3.0 (relayshield-screen) - 2026-12-25

### Added

- Skill permission fingerprinting in relayshield-screen. It records shell commands, network hosts, credential paths, environment variables, and installs, including inline installs in prose, and reports permission escalation when a later version asks for more than the pinned fingerprint allowed. Prose only changes do not escalate. Unknown is never called safe.
- relayshield-screen 0.3.0 on PyPI: https://pypi.org/project/relayshield-screen/0.3.0/
- RelayShield Screen CI v1.0.0 on GitHub Marketplace, free Action screening links, wallets, packages, and MCP servers in CI.
- Offline stub example in examples/offline-stub, deterministic fake screening with no network, key, or metered data.
- CycloneDX SBOM for this release in sbom/sbom-relayshield-screen-0.3.0.cdx.json, also attached to the GitHub release.

### Notes

- 77 tests passed before the PyPI publish. Twine check passed for wheel and source distribution.

## 0.2.0 - 2026-12-13

### Added

- One-click config generator (`relayshield-config`): emits a ready-to-paste
  mcp.json block for Claude Desktop, Claude Code, Cursor, or VS Code,
  pointing at the keyless free server by default, with `--endpoint` and
  `--token` overrides for a hosted tenant proxy.
- Quarantine plus approve/deny in `relayshield-screen`: with
  `--quarantine`, a new MCP server, or one whose fingerprint changed,
  exits 3 until it is approved with `--approve`. The fingerprint is a
  SHA-256 over the server URL and its exposed tool list. Approvals live
  in `~/.relayshield-screen/state.json` on the local machine.
- Pre-execution gate (`relayshield-gate`): screens a shell command, a
  file write, or a package install before it runs. Blocks on a denylist
  hit or a flagged URL, allows on unknown, and fails closed when the
  check did not run. `--exec` runs a shell command only if the gate
  allows it.


## 0.1.1 (relayshield-screen) - 2026-12-03

### Fixed

- `relayshield-screen` printed nothing and exited 0 when started through
  npm or npx, because the "am I the main module" check compared a symlink
  path with the resolved path. Exit 0 means "screened, no flags found", so
  a CI step could pass having checked nothing. The paths are now compared
  after `realpath`, and a test starts the CLI through a symlink.
- `package.json` now names `relayshield-screen-js` as the repository
  directory, so the npm page links to the right folder.

## 0.1.0 - 2026-11-29

### Added

- `relayshield-screen` CLI: screen an MCP server URL, a URL, a wallet
  address, or an email address against RelayShield live threat intel
  and print a verdict. Exit 0 for no flags found, 1 for flagged, 2
  when the check did not run. No verdict is ever called safe: the best
  a check returns is unknown.
- GitHub Action: screen an MCP server as a CI step
  (`relayshield-screen/action.yml`, with a full example workflow in
  `relayshield-screen/examples/screen-mcp-server.yml`). The step fails
  when the verdict is bad and also when the check did not run.
- Keyless free server default: the CLI and the Action call
  `https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp` with no
  account, no token, and no API key. Verified live 2026-11-29: the CLI
  screened `https://www.google.com` end to end and returned unknown,
  no flags found. The `--endpoint` and `--token` overrides point at a
  hosted tenant proxy, which needs a token.
- PyPI package `relayshield-screen` 0.1.0: `pip install
  relayshield-screen`.
