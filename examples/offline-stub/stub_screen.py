"""Deterministic offline screening stub. No network, no key, no metered data."""
VERDICTS = {
    "clean.example.com": "ALLOW",
    "review.example.com": "REVIEW",
    "evil.example.com": "BLOCK",
}
def screen(target):
    return VERDICTS.get(target, "UNAVAILABLE")
