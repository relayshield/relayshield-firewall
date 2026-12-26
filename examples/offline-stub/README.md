# Offline stub pattern
Deterministic fake screening for CI and demos: no network, no API key in prompt, no metered data, no real money.
Run: `python3 -m unittest test_offline_stub -v`
Proves ALLOW executes once, BLOCK never executes, REVIEW needs step-up approval, risk unavailable fails closed.
Repo: https://github.com/relayshield/relayshield-firewall
