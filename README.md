# RelayShield Firewall

<!-- mcp-name: io.github.relayshield/relayshield-firewall -->

**Screen any MCP server before you connect: free, no install, live threat intel.**

147 monitored Telegram marketplaces. 930K+ indicators. 12.5M+ citations. All live, and screened against every MCP server, link, wallet, and email you check.

[Watch the 30-second launch video](assets/relayshield-firewall-launch-30s.mp4): an agent connects to a poisoned server, the screen catches it, and the free check runs first.

## Try it in 30 seconds: no install, no account, no API key

Paste this into your MCP client config to connect to the free remote endpoint:

**Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "relayshield": {
      "url": "https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp"
    }
  }
}
```

**Claude Code (CLI):**

```bash
claude mcp add --transport http relayshield https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp
```

Quit and relaunch your client after editing. Then ask it to screen something:

```
Screen this MCP server before I connect: https://example-mcp-server.com/mcp
```

```
Check whether this wallet is safe to pay: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
```

```
Is this link a phishing page? https://suspicious-link.example.com
```

No install. No account. No API key. The endpoint is live now.

## Screen from your terminal or your CI

`relayshield-screen` is the free local CLI for the same screening. It prints a verdict and exits non-zero when the verdict is bad, so CI can fail the build. It screens and reports. It does not block or quarantine anything.

Install it:

```bash
pip install relayshield-screen
```

Screen an MCP server before you connect:

```bash
relayshield-screen https://example-mcp-server.com/mcp --type mcp-server
```

Screen a link, a wallet, or an email:

```bash
relayshield-screen https://suspicious-link.example.com
relayshield-screen 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
relayshield-screen someone@example.com
```

No account, no token, no API key. The CLI calls the keyless free server by default. To screen against your hosted demo or tenant proxy instead, pass `--endpoint` with the proxy URL and `--token` with your token.

Run it in CI with the GitHub Action. It screens an MCP server on every pull request and fails the step when the verdict is bad:

```yaml
- name: Screen the MCP server
  uses: relayshield/relayshield-firewall/relayshield-screen@v0.1.0
  with:
    target: "https://example-mcp-server.com/mcp"
    type: "mcp-server"
```

The CLI and the Action live in `relayshield-screen/` in this repo.

## Use it in ChatGPT

ChatGPT connects through the RelayShield Scam Checks plugin, which is live now. Search for "RelayShield Scam Checks" in ChatGPT and add it. There is no local config file to edit: the plugin talks to the same free screening server (`https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp`), so you can ask ChatGPT to screen a link, a wallet, or an email right in chat.

## What it screens

RelayShield screens against a live threat-intelligence corpus built from 147 monitored Telegram marketplaces, with 930K+ indicators and 12.5M+ citations. That corpus is what makes a verdict worth trusting: it comes from real criminal marketplaces, not a static list.

| Check | What it does |
|---|---|
| MCP server risk | Typosquat, IOC, and registration-age check for an MCP server before you connect |
| Link | Screen a URL for phishing and malware |
| Wallet | Screen a crypto wallet before you pay it |
| Email | Score a suspicious email for phishing signals, and check its links too |
| Breach | Email against 13B+ compromised-account records (subscription or partner key) |

The free endpoint gives you the screening tools. The hosted Firewall adds the console, the audit trail, and policy enforcement that flags and blocks at the tool call as policy dictates.

## Free tier and paid plans

Free screening, no card required. When you need more, Firewall Direct is $49 per month (20,000 screened calls included, $0.002 per call overage). MSP is $69 per month per client org. Firewall plus Agent Verifiers is $109 per month combined (saves $19 against the $128 separate total).

Pay as you go is also available: counterparty screen $0.10, pin check $0.02, passport issue $0.50, intent bind $0.10, intent settle check $0.10. All in USDC on Base via x402.

## More from RelayShield

- [Developers and API docs](https://api.relayshield.net/developers): get an API key, read the docs, and build on the same screening.
- [Blog](https://blog.relayshield.net): threat write-ups and release notes.
- [Shopify Order Screening](https://apps.shopify.com/relayshield-order-screening): the same screening for Shopify orders. Free 100 screenings, Paid $29 per month, Prevention $49 per month.
- [Free MCP server](https://github.com/relayshield/relayshield-mcp): the keyless `relayshield-free-mcp` server with check_link, check_wallet, check_email, and check_breach. Install with `pip install relayshield-mcp` or run with `uvx relayshield-mcp`.
- [Crypto Shield Mobile](https://cryptoshieldmobile.relayshield.net/): read-only wallet security for Solana, EVM, TON, Bitcoin, and XRP. Available on the Solana dApp Store.
- [RelayShield Chrome extension](https://chromewebstore.google.com/detail/relayshield-link-wallet-e/fjpgbkdoekbmdfcbdpgnepbhaceilpbk): link, wallet, and email scam checks in the browser.
- [Telegram bot](https://t.me/relayshield_bot): free scam checks in chat.
- [WhatsApp bot](https://wa.me/17407373961): message a link, wallet, or email.

## What this repo is

This is the flagship repo for the RelayShield MCP Proxy Firewall. It is the front door: the free remote endpoint, the screening tools, and the links to everything else RelayShield builds. If you want to screen an MCP server before you connect, start here.
