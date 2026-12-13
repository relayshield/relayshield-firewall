# Contributing

Thanks for helping MCP builders screen servers before they connect.

## Run the tests

Python package (`relayshield-screen/`):

```bash
cd relayshield-screen
pip install -e .
python3 -m pytest tests -q
```

Node package (`relayshield-screen-js/`, Node 18+):

```bash
cd relayshield-screen-js
node --test
```

## Rules

- Verdicts are never "safe". The best verdict is `unknown` (no flags found).
- Exit codes are a contract: 0 no flags found, 1 flagged, 2 check did not run, 3 quarantined. Do not change them without a changelog entry.
- New checks need a test with a fake server or fixture; no live-network tests.
- Keep the free path keyless: no account or API key required for screening.
- One change per PR, with the test output in the PR description.
