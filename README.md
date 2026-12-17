# workiq-mcp-bridge

Local loopback Streamable HTTP MCP bridge for `@microsoft/workiq` (and any other stdio MCP server such as `@azure-devops/mcp` or `@azure/mcp`).

Designed for [Amplifier Constellation](https://microsoft.github.io/amplifier-constellation/) assistants across **macOS, Windows, and Linux**:
- Bridges a single long-lived stdio MCP child process behind an authenticated loopback HTTP endpoint (`http://127.0.0.1:47910/mcp`) so multiple local consumers (Agent Instance, Vigil monitors) share one authenticated WorkIQ session without repeated SSO prompts.
- Supports both modern MCP (`2026-07-28`) and legacy (`2025-06-18`) handshakes.
- Enforces loopback-only binding and private bearer-token authentication by default (`0600` on POSIX).

## Install

```bash
uv tool install git+https://github.com/bkrabach/workiq-mcp-bridge
```

Or with `pip`:

```bash
pip install git+https://github.com/bkrabach/workiq-mcp-bridge
```

## Quick Start

1. Generate a private bearer token file (never printed to stdout):
   ```bash
   workiq-mcp-bridge init-token
   ```
2. Start the bridge for Microsoft WorkIQ (recommended: pin your local `node` + `@microsoft/workiq/bin/workiq.js` and pass `--account <your-work-email>` so macOS/Windows native SSO binds cleanly to one account):
   ```bash
   workiq-mcp-bridge serve \
     --host 127.0.0.1 \
     --port 47910 \
     --command node \
     --arg /path/to/node_modules/@microsoft/workiq/bin/workiq.js \
     --arg mcp \
     --arg --account --arg you@example.com \
     --arg --log-level --arg None
   ```
3. Check health:
   ```bash
   workiq-mcp-bridge health --port 47910
   ```
