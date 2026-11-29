"""Verdict parsing for the RelayShield screening tools.

The endpoint returns plain-text results. This module turns that text
into a pass or flag decision, so the CLI can exit non-zero on a bad
verdict and CI can fail the build.

Verdict vocabulary, verified against the live free endpoint:
- check_link returns "[FLAGGED] <url>" or "[UNKNOWN] <url>". The best
  verdict this check returns is unknown: absence of evidence is not
  evidence of absence. This module never calls a target safe.
- check_wallet returns "Risk: CRITICAL, HIGH, MEDIUM, LOW, or
  unknown". LOW means no flags were found, not that the wallet is
  safe.
- check_breach returns "Breaches found: N" followed by the named
  sources. Any count above zero is a flag.
"""

import re


class Verdict:
    def __init__(self, passed, label, detail):
        self.passed = passed
        self.label = label
        self.detail = detail

    def __repr__(self):
        return "Verdict(passed=%r, label=%r)" % (self.passed, self.label)


class VerdictParseError(Exception):
    """The result text did not contain a verdict we recognise."""


def parse_link_result(text):
    """Parse a check_link result. FLAGGED fails, UNKNOWN passes."""
    match = re.search(r"\[(FLAGGED|UNKNOWN)\]", text, re.IGNORECASE)
    if match:
        flagged = match.group(1).upper() == "FLAGGED"
        label = "FLAGGED" if flagged else "unknown"
        return Verdict(not flagged, label, text.strip())
    if re.search(r"\bflagged\b", text, re.IGNORECASE):
        return Verdict(False, "FLAGGED", text.strip())
    raise VerdictParseError(
        "Could not find a FLAGGED or UNKNOWN verdict in the link result."
    )


def parse_wallet_result(text):
    """Parse a check_wallet result. MEDIUM and above fails, LOW passes."""
    match = re.search(
        r"Risk:\s*(CRITICAL|HIGH|MEDIUM|LOW|unknown)", text, re.IGNORECASE
    )
    if not match:
        raise VerdictParseError(
            "Could not find a Risk level in the wallet result."
        )
    risk = match.group(1).upper()
    bad = risk in ("CRITICAL", "HIGH", "MEDIUM")
    return Verdict(not bad, "risk " + risk.lower(), text.strip())


def parse_breach_result(text):
    """Parse a check_breach result. Any breach found fails."""
    match = re.search(r"Breaches found:\s*(\d+)", text, re.IGNORECASE)
    if not match:
        raise VerdictParseError(
            "Could not find a breach count in the breach result."
        )
    count = int(match.group(1))
    label = "%d breach%s found" % (count, "" if count == 1 else "es")
    return Verdict(count == 0, label, text.strip())
