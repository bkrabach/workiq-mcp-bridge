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

## Tool-Scoped Bearer Tokens

A single `--token-file` continues to grant unrestricted access by default (or can be restricted with `--allow-tools read-only` or `--allow-tools fetch,retrieve`).

For multiple callers with least-privilege scopes, pass `--tokens-file` (or set `WORKIQ_BRIDGE_TOKENS_FILE` / JSON `WORKIQ_BRIDGE_TOKENS`):

```toml
[tokens.admin]
token_file = "admin-token"
allow_tools = "*"

[tokens.teams-reader]
token_file = "reader-token"
preset = "read-only"  # discover, fetch, fetch_blob, get_schema, list_agents, retrieve, search_paths

[tokens.custom]
token_env = "WORKIQ_CUSTOM_TOKEN"
allow_tools = ["fetch", "retrieve"]
```

- `tools/list` filters visible tools to the caller's allowed set.
- `tools/call` rejects disallowed tools with JSON-RPC `-32602` (`Permission denied`) and writes a sanitized audit log entry without forwarding to upstream.
- Scoped callers receive sanitized upstream errors without `stderr_tail` or account-bearing operator remedies.
- On POSIX, a `--tokens-file` containing inline `token` secrets must be mode `0600` (group/world-readable files are refused); prefer `token_file` or `token_env` references. Bridge token environment variables (`WORKIQ_BRIDGE_TOKENS`, `WORKIQ_BRIDGE_TOKENS_FILE`, and any configured `token_env` names) are stripped from the supervised upstream child environment.
- Binding a non-loopback address (`--allow-non-loopback`) requires at least one configured bearer token and fails closed otherwise. **Transport security note:** this bridge serves plaintext HTTP, so only expose a non-loopback bind over an encrypted private network (such as Tailscale) or behind a TLS-terminating reverse proxy.

## Upstream Schema-Drop Auto-Recovery

If the supervised upstream drops its registered tool schema (e.g. returning `-32602 Unknown tool` for a previously known tool whose absence is confirmed via a live `tools/list` probe, or `tools/list` dropping to `0` tools after previously being ready), `StdioMcpSupervisor` performs a clean single-flight restart with bounded exponential backoff and a circuit breaker. After recovery, only explicitly retry-safe read-only tools present in the refreshed `tools/list` are automatically retried once; mutating tools are never replayed. `/health` exposes safe counters (`upstream_restarts`, `last_restart_reason`, `scoped_tokens_count`) without leaking secrets or local paths.
