# RelayShield MCP Server: install instructions for Cline

Disclosure: this server is run by RelayShield.

## What this is

A remote MCP server for threat screening: check links, domains, wallets, emails and other indicators against the RelayShield corpus before an agent acts on them. No local build, no API key for the free endpoint.

## Install

1. Do not clone or build anything. This is a remote server.
2. Open Cline MCP settings (cline_mcp_settings.json).
3. Add this entry inside "mcpServers":

```json
{
  "mcpServers": {
    "relayshield": {
      "url": "https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp",
      "disabled": false,
      "alwaysAllow": []
    }
  }
}
```

4. Save the settings file and restart Cline or toggle the server off and on in the MCP Servers panel.
5. Confirm the relayshield server shows as connected and its tools are listed.

## Verify

Ask Cline to screen a known test indicator, for example a suspicious login URL, using the RelayShield tools. A verdict of unknown or no flags found is a valid result. Never report an indicator as safe.

## Troubleshooting

- Server does not connect: confirm the URL is exactly https://relayshieldadmin-relayshield-free-mcp.hf.space/mcp with no trailing path changes.
- Tools list empty: toggle the server in the MCP Servers panel, then restart VS Code.
- No API key prompt should appear for the free endpoint. If one does, stop and report it instead of entering a key.
