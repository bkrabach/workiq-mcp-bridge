"""HTTP server, loopback guard, bearer auth, and scoped token enforcement."""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
from collections.abc import Sequence
from pathlib import Path

from aiohttp import web

from workiq_mcp_bridge.bridge import McpHttpBridge, StdioMcpSupervisor, _log_token
from workiq_mcp_bridge.tokens import (
    READ_ONLY_TOOLS_PRESET,
    TOKENS_ENV_VAR,
    TOKENS_FILE_ENV_VAR,
    TokenSpec,
    format_token_scopes_summary,
    generate_token_file,
    load_token_file,
    load_tokens_config,
    load_tokens_from_env,
    parse_tokens_config,
    resolve_allow_tools,
    validate_token_specs,
)

logger = logging.getLogger("workiq_mcp_bridge")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 47910

SUPERVISOR_KEY: web.AppKey[StdioMcpSupervisor] = web.AppKey(
    "supervisor", StdioMcpSupervisor
)
BRIDGE_KEY: web.AppKey[McpHttpBridge] = web.AppKey("bridge", McpHttpBridge)

__all__ = [
    "BRIDGE_KEY",
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "READ_ONLY_TOOLS_PRESET",
    "SUPERVISOR_KEY",
    "TOKENS_ENV_VAR",
    "TOKENS_FILE_ENV_VAR",
    "TokenSpec",
    "create_app",
    "ensure_loopback_host",
    "format_token_scopes_summary",
    "generate_token_file",
    "is_loopback_host",
    "load_token_file",
    "load_tokens_config",
    "load_tokens_from_env",
    "parse_tokens_config",
    "resolve_allow_tools",
    "run_server",
    "validate_bind_and_auth",
    "validate_token_specs",
]


def is_loopback_host(host: str) -> bool:
    """Return True iff ``host`` resolves statically to a loopback host or IP."""
    normalized = host.strip()
    if not normalized:
        return False
    if normalized.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def ensure_loopback_host(host: str, *, allow_non_loopback: bool = False) -> str:
    """Validate that ``host`` is a loopback address unless explicitly overridden."""
    normalized = host.strip()
    if not normalized:
        raise ValueError("Host must be non-empty")
    if allow_non_loopback or is_loopback_host(normalized):
        return normalized
    try:
        ipaddress.ip_address(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}'. "
            "Use 127.0.0.1/::1 or pass --allow-non-loopback explicitly."
        ) from exc
    raise ValueError(
        f"Refusing to bind non-loopback address '{host}'. "
        "Use 127.0.0.1/::1 or pass --allow-non-loopback explicitly."
    )


def validate_bind_and_auth(
    host: str,
    *,
    allow_non_loopback: bool = False,
    tokens: Sequence[TokenSpec],
) -> tuple[str, tuple[TokenSpec, ...]]:
    """Enforce loopback guard and fail-closed bearer authentication for startup."""
    safe_host = ensure_loopback_host(host, allow_non_loopback=allow_non_loopback)
    non_loopback = allow_non_loopback or not is_loopback_host(safe_host)
    if not tokens:
        if non_loopback:
            raise ValueError(
                "Refusing unauthenticated non-loopback startup: at least one bearer token "
                "must be configured when binding a non-loopback host or using --allow-non-loopback."
            )
        raise ValueError("At least one non-empty bearer token is required")
    return safe_host, validate_token_specs(tokens)


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    candidate = parts[1].strip()
    return candidate or None


def _authenticate_request(
    request: web.Request,
    encoded_tokens: tuple[tuple[TokenSpec, bytes], ...],
) -> TokenSpec | None:
    presented = _extract_bearer_token(request.headers.get("Authorization"))
    if presented is None:
        return None
    presented_bytes = presented.encode("utf-8")
    matched: TokenSpec | None = None
    for spec, secret_bytes in encoded_tokens:
        if hmac.compare_digest(presented_bytes, secret_bytes):
            matched = spec
    return matched


def _unauthorized_response() -> web.Response:
    return web.json_response(
        {"error": "Unauthorized"},
        status=401,
        headers={"WWW-Authenticate": "Bearer"},
    )


def create_app(
    supervisor: StdioMcpSupervisor,
    *,
    auth_token: str | None = None,
    tokens: Sequence[TokenSpec] | None = None,
    warm_start: bool = True,
) -> web.Application:
    """Build the aiohttp ``web.Application`` serving ``GET /health`` and ``POST /mcp``."""
    combined: list[TokenSpec] = []
    if auth_token is not None:
        if not isinstance(auth_token, str) or not auth_token.strip():
            raise ValueError("auth_token must be non-empty")
        combined.append(TokenSpec(name="default", token=auth_token.strip(), allow_tools=None))
    if tokens is not None:
        combined.extend(tokens)

    resolved_tokens = validate_token_specs(combined)
    token_env_vars = [spec.source_env for spec in resolved_tokens if spec.source_env]
    if token_env_vars:
        supervisor.add_stripped_env_vars(token_env_vars)
    encoded_tokens = tuple((spec, spec.token.encode("utf-8")) for spec in resolved_tokens)
    scoped_tokens_count = sum(1 for spec in resolved_tokens if spec.is_scoped)

    bridge = McpHttpBridge(supervisor)
    app = web.Application(client_max_size=16 * 1024 * 1024)
    app[SUPERVISOR_KEY] = supervisor
    app[BRIDGE_KEY] = bridge

    async def _on_startup(_app: web.Application) -> None:
        if warm_start:
            try:
                await supervisor.start()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Upstream warm-start failed; will retry on first request: %s", exc)

    async def _on_cleanup(_app: web.Application) -> None:
        await supervisor.close()

    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)

    async def handle_health(_request: web.Request) -> web.Response:
        payload = supervisor.health_snapshot()
        if scoped_tokens_count > 0:
            payload["scoped_tokens_count"] = scoped_tokens_count
        return web.json_response(payload)

    async def handle_mcp_post(request: web.Request) -> web.Response:
        caller = _authenticate_request(request, encoded_tokens)
        if caller is None:
            return _unauthorized_response()

        try:
            raw_bytes = await request.read()
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return web.json_response(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON"},
                },
                status=400,
            )

        method_name = payload.get("method") if isinstance(payload, dict) else "<invalid>"
        result = await bridge.handle_request(
            payload,
            request.headers,
            allowed_tools=caller.allow_tools,
            caller_name=caller.name,
        )
        logger.info(
            "POST /mcp caller=%r method=%r status=%d",
            _log_token(caller.name),
            _log_token(method_name),
            result.status,
        )

        if result.body is None:
            return web.Response(status=result.status, headers=result.headers)
        return web.json_response(result.body, status=result.status, headers=result.headers)

    async def handle_mcp_delete(request: web.Request) -> web.Response:
        if _authenticate_request(request, encoded_tokens) is None:
            return _unauthorized_response()
        return web.Response(status=204)

    async def handle_mcp_get(_request: web.Request) -> web.Response:
        return web.Response(status=405, headers={"Allow": "POST, DELETE"})

    app.router.add_get("/health", handle_health)
    app.router.add_post("/mcp", handle_mcp_post)
    app.router.add_delete("/mcp", handle_mcp_delete)
    app.router.add_get("/mcp", handle_mcp_get)
    return app


def _collect_server_tokens(
    *,
    token_file: Path | None,
    tokens_file: Path | None,
    tokens: Sequence[TokenSpec] | None,
    allow_tools: str | Sequence[str] | None,
) -> list[TokenSpec]:
    if allow_tools is not None and token_file is None:
        raise ValueError("allow_tools requires token_file to be set")
    resolved: list[TokenSpec] = []
    if token_file is not None:
        primary_secret = load_token_file(token_file)
        primary_scope = (
            resolve_allow_tools(allow_tools=allow_tools)
            if allow_tools is not None
            else None
        )
        resolved.append(
            TokenSpec(name="default", token=primary_secret, allow_tools=primary_scope)
        )
    if tokens_file is not None:
        resolved.extend(load_tokens_config(tokens_file))
    if tokens is not None:
        resolved.extend(tokens)
    return resolved


def run_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    token_file: Path | None = None,
    tokens_file: Path | None = None,
    tokens: Sequence[TokenSpec] | None = None,
    allow_tools: str | Sequence[str] | None = None,
    command: str,
    args: tuple[str, ...],
    timeout: float = 120.0,
    allow_non_loopback: bool = False,
    warm_start: bool = True,
) -> None:
    """Validate configuration and run the blocking aiohttp HTTP server."""
    safe_host = ensure_loopback_host(host, allow_non_loopback=allow_non_loopback)
    collected = _collect_server_tokens(
        token_file=token_file,
        tokens_file=tokens_file,
        tokens=tokens,
        allow_tools=allow_tools,
    )
    safe_host, validated_tokens = validate_bind_and_auth(
        safe_host,
        allow_non_loopback=allow_non_loopback,
        tokens=collected,
    )
    token_env_vars = sorted({spec.source_env for spec in validated_tokens if spec.source_env})
    supervisor = StdioMcpSupervisor(
        command=command,
        args=args,
        request_timeout=timeout,
        strip_env_vars=token_env_vars,
    )
    app = create_app(supervisor, tokens=validated_tokens, warm_start=warm_start)
    scope_notice = format_token_scopes_summary(validated_tokens)
    if allow_non_loopback or not is_loopback_host(safe_host):
        logger.warning(
            "Non-loopback bind active on http://%s:%d/mcp with %d authenticated token(s): %s "
            "(plaintext HTTP — only expose over Tailscale or behind a TLS-terminating reverse proxy)",
            safe_host,
            port,
            len(validated_tokens),
            scope_notice,
        )
    else:
        logger.info(
            "Listening on http://%s:%d/mcp with %d token(s): %s",
            safe_host,
            port,
            len(validated_tokens),
            scope_notice,
        )
    web.run_app(app, host=safe_host, port=port, access_log=None, print=None)
