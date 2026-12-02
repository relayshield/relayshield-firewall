/**
 * Quarantine plus approve/deny for MCP servers.
 *
 * A new MCP server, or one whose fingerprint changed, is held in
 * quarantine until a human approves it. The fingerprint is a SHA-256
 * over the server URL and the sorted list of tool names the server
 * exposes (from tools/list). A server that cannot be listed
 * fingerprints on its URL alone, and a server that later starts
 * answering tools/list changes fingerprint, which is the correct
 * behaviour: something about the server changed, so it goes back to
 * quarantine.
 *
 * State lives in one JSON file on the local machine, by default
 * ~/.relayshield-screen/state.json. Nothing leaves the machine. The
 * hosted RelayShield Firewall enforces the same idea server-side
 * with its fingerprint denylist; this is the local, per-developer
 * version.
 *
 * Status values:
 * - "new": the URL has never been seen.
 * - "changed": the URL is known, but the fingerprint is different.
 * - "approved": the URL is known with this exact fingerprint, and a
 *   human approved it.
 *
 * The fingerprint is byte-identical to the one the Python
 * relayshield-screen CLI computes for the same input, so an approval
 * recorded by one CLI is recognised by the other.
 */

import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_STATE_FILE = path.join(
  os.homedir(),
  ".relayshield-screen",
  "state.json"
);

function canonicalJson(url, tools) {
  // Match Python json.dumps({...}, sort_keys=True) exactly: keys
  // sorted ("tools" before "url"), ", " and ": " separators.
  const toolsPart =
    tools === null
      ? "null"
      : `[${[...tools]
          .sort()
          .map((t) => JSON.stringify(t))
          .join(", ")}]`;
  return `{"tools": ${toolsPart}, "url": ${JSON.stringify(url)}}`;
}

/**
 * Fingerprint a server from its URL and its tool list.
 *
 * @param {string} url Server URL.
 * @param {string[]|null} [tools] List of tool names, or null when the
 *   tool list could not be fetched.
 * @returns {string} SHA-256 hex digest.
 */
export function computeFingerprint(url, tools = null) {
  return createHash("sha256")
    .update(canonicalJson(url, tools), "utf8")
    .digest("hex");
}

function nowIso() {
  // UTC ISO timestamp without milliseconds, matching the Python CLI.
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

export class QuarantineStore {
  /**
   * @param {string} [filePath] Path to the local state file.
   */
  constructor(filePath = DEFAULT_STATE_FILE) {
    this.path = filePath;
    this.servers = {};
    this._load();
  }

  _load() {
    try {
      const data = JSON.parse(fs.readFileSync(this.path, "utf8"));
      if (data && typeof data === "object" && typeof data.servers === "object") {
        this.servers = data.servers;
      }
    } catch {
      // Missing or corrupt state file: start empty.
    }
  }

  save() {
    const directory = path.dirname(this.path);
    if (directory) {
      fs.mkdirSync(directory, { recursive: true });
    }
    const tmpPath = `${this.path}.tmp`;
    fs.writeFileSync(
      tmpPath,
      `${JSON.stringify({ servers: this.servers }, null, 2)}\n`,
      "utf8"
    );
    fs.renameSync(tmpPath, this.path);
  }

  /**
   * Check a server against the store.
   *
   * @returns {{status: string, record: object|null}} status is "new",
   *   "changed", or "approved". Checking updates last_seen for a
   *   known URL.
   */
  check(url, fingerprint) {
    const record = this.servers[url];
    if (record === undefined) {
      return { status: "new", record: null };
    }
    record.last_seen = nowIso();
    if (record.fingerprint !== fingerprint) {
      return { status: "changed", record };
    }
    if (record.status === "approved") {
      return { status: "approved", record };
    }
    return { status: "changed", record };
  }

  /**
   * Record a fingerprint as approved for a URL. Returns the record.
   */
  approve(url, fingerprint) {
    const record = this.servers[url] ?? {};
    record.fingerprint = fingerprint;
    record.status = "approved";
    record.first_seen = record.first_seen ?? nowIso();
    record.last_seen = nowIso();
    record.approved_at = nowIso();
    this.servers[url] = record;
    this.save();
    return record;
  }

  /**
   * Record that a URL was seen with a fingerprint, still quarantined.
   */
  recordSeen(url, fingerprint) {
    const record = this.servers[url] ?? {};
    record.fingerprint = fingerprint;
    record.status = "quarantined";
    record.first_seen = record.first_seen ?? nowIso();
    record.last_seen = nowIso();
    this.servers[url] = record;
    this.save();
    return record;
  }
}
