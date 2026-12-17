"""HTTP server, loopback guard, bearer auth, and token management."""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import os
import secrets
from pathlib import Path

from aiohttp import web

from workiq_mcp_bridge.bridge import McpHttpBridge, StdioMcpSupervisor

logger = logging.getLogger("workiq_mcp_bridge")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 47910

SUPERVISOR_KEY: web.AppKey[StdioMcpSupervisor] = web.AppKey(
    "supervisor", StdioMcpSupervisor
)
BRIDGE_KEY: web.AppKey[McpHttpBridge] = web.AppKey("bridge", McpHttpBridge)


def ensure_loopback_host(host: str, *, allow_non_loopback: bool = False) -> str:
    """Validate that ``host`` is a loopback address unless explicitly overridden."""
    normalized = host.strip()
    if allow_non_loopback:
        return normalized
    if normalized.lower() == "localhost":
        return normalized
    try:
        addr = ipaddress.ip_address(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}'. "
            "Use 127.0.0.1/::1 or pass --allow-non-loopback explicitly."
        ) from exc
    if not addr.is_loopback:
        raise ValueError(
            f"Refusing to bind non-loopback address '{host}'. "
            "Use 127.0.0.1/::1 or pass --allow-non-loopback explicitly."
        )
    return normalized


def generate_token_file(token_path: Path, *, force: bool = False) -> Path:
    """Generate a 32-byte random hex token file with strict ``0600`` permissions."""
    path = Path(token_path).expanduser()
    if path.exists() and not force:
        raise FileExistsError(f"Token file already exists: {path}")

    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(parent, 0o700)

    token = secrets.token_hex(32)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def load_token_file(token_path: Path) -> str:
    """Load and validate a bearer token from disk without logging it."""
    path = Path(token_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Token file not found: {path}")
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"Token file is empty: {path}")
    return token


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    candidate = parts[1].strip()
    return candidate or None


def create_app(
    supervisor: StdioMcpSupervisor,
    *,
    auth_token: str,
    warm_start: bool = True,
) -> web.Application:
    """Build the aiohttp ``web.Application`` serving ``GET /health`` and ``POST /mcp``."""
    if not auth_token:
        raise ValueError("auth_token must be non-empty")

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

    def _authorized(request: web.Request) -> bool:
        presented = _extract_bearer_token(request.headers.get("Authorization"))
        if presented is None:
            return False
        return hmac.compare_digest(presented.encode("utf-8"), auth_token.encode("utf-8"))

    async def handle_health(_request: web.Request) -> web.Response:
        return web.json_response(supervisor.health_snapshot())

    async def handle_mcp_post(request: web.Request) -> web.Response:
        if not _authorized(request):
            return web.json_response(
                {"error": "Unauthorized"},
                status=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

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
        result = await bridge.handle_request(payload, request.headers)
        logger.info("POST /mcp method=%s status=%d", method_name, result.status)

        if result.body is None:
            return web.Response(status=result.status, headers=result.headers)
        return web.json_response(result.body, status=result.status, headers=result.headers)

    async def handle_mcp_delete(request: web.Request) -> web.Response:
        if not _authorized(request):
            return web.json_response(
                {"error": "Unauthorized"},
                status=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return web.Response(status=204)

    async def handle_mcp_get(_request: web.Request) -> web.Response:
        return web.Response(status=405, headers={"Allow": "POST, DELETE"})

    app.router.add_get("/health", handle_health)
    app.router.add_post("/mcp", handle_mcp_post)
    app.router.add_delete("/mcp", handle_mcp_delete)
    app.router.add_get("/mcp", handle_mcp_get)
    return app


def run_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    token_file: Path,
    command: str,
    args: tuple[str, ...],
    timeout: float = 120.0,
    allow_non_loopback: bool = False,
    warm_start: bool = True,
) -> None:
    """Validate configuration and run the blocking aiohttp HTTP server."""
    safe_host = ensure_loopback_host(host, allow_non_loopback=allow_non_loopback)
    auth_token = load_token_file(token_file)
    supervisor = StdioMcpSupervisor(
        command=command,
        args=args,
        request_timeout=timeout,
    )
    app = create_app(supervisor, auth_token=auth_token, warm_start=warm_start)
    logger.info("Listening on http://%s:%d/mcp", safe_host, port)
    web.run_app(app, host=safe_host, port=port, access_log=None, print=None)
