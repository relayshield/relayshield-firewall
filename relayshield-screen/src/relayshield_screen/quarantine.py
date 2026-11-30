"""Quarantine plus approve/deny for MCP servers.

A new MCP server, or one whose fingerprint changed, is held in
quarantine until a human approves it. The fingerprint is a SHA-256
over the server URL and the sorted list of tool names the server
exposes (from tools/list). A server that cannot be listed fingerprints
on its URL alone, and a server that later starts answering tools/list
changes fingerprint, which is the correct behaviour: something about
the server changed, so it goes back to quarantine.

State lives in one JSON file on the local machine, by default
~/.relayshield-screen/state.json. Nothing leaves the machine. The
hosted RelayShield Firewall enforces the same idea server-side with
its fingerprint denylist; this is the local, per-developer version.

Status values:
- "new": the URL has never been seen.
- "changed": the URL is known, but the fingerprint is different.
- "approved": the URL is known with this exact fingerprint, and a
  human approved it.
"""

import hashlib
import json
import os
import time

DEFAULT_STATE_FILE = os.path.expanduser("~/.relayshield-screen/state.json")


def compute_fingerprint(url, tools=None):
    """Fingerprint a server from its URL and its tool list.

    tools is a list of tool names, or None when the tool list could
    not be fetched. The fingerprint is stable for the same input and
    changes when either the URL or the tool list changes.
    """
    canonical = json.dumps(
        {
            "url": url,
            "tools": sorted(tools) if tools is not None else None,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class QuarantineStore:
    """The local approval state file."""

    def __init__(self, path=DEFAULT_STATE_FILE):
        self.path = os.path.expanduser(path)
        self.servers = {}
        self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return
        if isinstance(data, dict) and isinstance(data.get("servers"), dict):
            self.servers = data["servers"]

    def save(self):
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp_path = self.path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump({"servers": self.servers}, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_path, self.path)

    def check(self, url, fingerprint):
        """Check a server against the store.

        Returns (status, record) where status is "new", "changed", or
        "approved". A new or changed server is quarantined until it is
        approved. Checking updates last_seen for a known URL.
        """
        record = self.servers.get(url)
        if record is None:
            return "new", None
        record["last_seen"] = _now()
        if record.get("fingerprint") != fingerprint:
            return "changed", record
        if record.get("status") == "approved":
            return "approved", record
        return "changed", record

    def approve(self, url, fingerprint):
        """Record a fingerprint as approved for a URL. Returns the record."""
        record = self.servers.get(url) or {}
        record.update(
            {
                "fingerprint": fingerprint,
                "status": "approved",
                "first_seen": record.get("first_seen", _now()),
                "last_seen": _now(),
                "approved_at": _now(),
            }
        )
        self.servers[url] = record
        self.save()
        return record

    def record_seen(self, url, fingerprint):
        """Record that a URL was seen with a fingerprint, still quarantined."""
        record = self.servers.get(url) or {}
        record.update(
            {
                "fingerprint": fingerprint,
                "status": "quarantined",
                "first_seen": record.get("first_seen", _now()),
                "last_seen": _now(),
            }
        )
        self.servers[url] = record
        self.save()
        return record
