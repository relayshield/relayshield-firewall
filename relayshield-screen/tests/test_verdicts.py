"""Unit tests for verdict parsing.

The example result strings here are the real formats returned by the
live RelayShield free endpoint, captured 2026-11-29.
"""

import unittest

from relayshield_screen.verdicts import (
    VerdictParseError,
    parse_breach_result,
    parse_link_result,
    parse_wallet_result,
)

LINK_UNKNOWN = (
    "[UNKNOWN] https://www.google.com\n"
    "Signals: IOC corpus=False | threat feeds=False | domain age=10667d\n"
    "Note: the best verdict this check returns is 'unknown' - absence of "
    "evidence is not evidence of absence."
)

LINK_FLAGGED = (
    "[FLAGGED] https://phishing.example.com\n"
    "Signals: IOC corpus=True | threat feeds=True | domain age=3d\n"
    "Matched: known phishing kit, reported 12 times."
)

WALLET_LOW = (
    "Address: 0x742d35cc6634c0532925a3b844bc454e4438f44e\n"
    "Chain: evm | Risk: LOW\n"
    "- No flags: nothing known against this address "
    "(verdict 'unknown', not 'safe')."
)

WALLET_HIGH = (
    "Address: 0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"
    "Chain: evm | Risk: HIGH\n"
    "- Scam: drainer kit association, 3 reports."
)

WALLET_MEDIUM = (
    "Address: 0x1111111111111111111111111111111111111111\n"
    "Chain: evm | Risk: MEDIUM\n"
    "- Phishing: linked to a reported phishing page."
)

BREACH_ZERO = "Email: clean@example.com\nBreaches found: 0\n"

BREACH_MANY = (
    "Email: test@example.com\n"
    "Breaches found: 275\n"
    "- Adobe (2013-10-04)\n"
    "- Stratfor (2011-12-24)\n"
    "- Yahoo (2012-07-11)\n"
)


class TestLinkVerdicts(unittest.TestCase):
    def test_unknown_passes(self):
        verdict = parse_link_result(LINK_UNKNOWN)
        self.assertTrue(verdict.passed)
        self.assertEqual(verdict.label, "unknown")

    def test_flagged_fails(self):
        verdict = parse_link_result(LINK_FLAGGED)
        self.assertFalse(verdict.passed)
        self.assertEqual(verdict.label, "FLAGGED")

    def test_unrecognised_result_raises(self):
        with self.assertRaises(VerdictParseError):
            parse_link_result("something with no verdict in it")


class TestWalletVerdicts(unittest.TestCase):
    def test_low_passes(self):
        verdict = parse_wallet_result(WALLET_LOW)
        self.assertTrue(verdict.passed)
        self.assertEqual(verdict.label, "risk low")

    def test_high_fails(self):
        verdict = parse_wallet_result(WALLET_HIGH)
        self.assertFalse(verdict.passed)

    def test_medium_fails(self):
        verdict = parse_wallet_result(WALLET_MEDIUM)
        self.assertFalse(verdict.passed)

    def test_unrecognised_result_raises(self):
        with self.assertRaises(VerdictParseError):
            parse_wallet_result("no risk level here")


class TestBreachVerdicts(unittest.TestCase):
    def test_zero_breaches_passes(self):
        verdict = parse_breach_result(BREACH_ZERO)
        self.assertTrue(verdict.passed)
        self.assertEqual(verdict.label, "0 breaches found")

    def test_many_breaches_fails(self):
        verdict = parse_breach_result(BREACH_MANY)
        self.assertFalse(verdict.passed)
        self.assertEqual(verdict.label, "275 breaches found")

    def test_unrecognised_result_raises(self):
        with self.assertRaises(VerdictParseError):
            parse_breach_result("no count here")


if __name__ == "__main__":
    unittest.main()
