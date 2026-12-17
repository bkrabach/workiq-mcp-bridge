"""Core stdio MCP supervisor and dual-era HTTP MCP protocol bridge."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import logging
import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("workiq_mcp_bridge")

SERVER_NAME = "workiq-mcp-bridge"
SERVER_VERSION = "0.1.0"

PROTOCOL_2026 = "2026-07-28"
LEGACY_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-06-18",
    "2025-11-25",
    "2026-07-28",
)
ALL_ACCEPTED_VERSIONS: frozenset[str] = frozenset(
    (*LEGACY_PROTOCOL_VERSIONS, PROTOCOL_2026)
)
DEFAULT_LEGACY_VERSION = "2025-06-18"
DEFAULT_UPSTREAM_PROTOCOL_VERSION = "2025-06-18"

DEFAULT_TTL_MS = 300_000
DEFAULT_CACHE_SCOPE = "private"
ROUTING_HEADER_MISMATCH_CODE = -32020
STDIO_LINE_LIMIT = 16 * 1024 * 1024  # 16 MiB for large Graph/WorkIQ payloads

META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

DEFAULT_UPSTREAM_COMMAND = "npx"
DEFAULT_UPSTREAM_ARGS: tuple[str, ...] = (
    "-y",
    "@microsoft/workiq",
    "mcp",
    "--log-level",
    "None",
)

DEFAULT_WORKIQ_INSTRUCTIONS = (
    "Microsoft Work IQ MCP bridge for Microsoft 365 (Graph, mail, calendar, Teams, files). "
    "Prefer read-only discovery tools (discover, search_paths, get_schema, fetch, retrieve, "
    "call_function, fetch_blob) before calling write tools (create_entity, update_entity, "
    "delete_entity, do_action). Keep queries bounded with $top and $select."
)

_ENCODED_WORD_RE = re.compile(
    r"^=\?(?:base64|utf-8\?b)\?([A-Za-z0-9+/=_-]+)\?=$",
    re.IGNORECASE,
)
_MODERN_ONLY_RESULT_KEYS = ("resultType", "ttlMs", "cacheScope")


class UpstreamError(Exception):
    """JSON-RPC or transport error returned by the supervised upstream stdio server."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_jsonrpc_error(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


class UpstreamDisconnectedError(UpstreamError):
    """Raised when the upstream stdio process exits or closes stdout mid-call."""


class UpstreamTimeoutError(UpstreamError):
    """Raised when an upstream stdio RPC exceeds the configured timeout."""


def decode_mcp_header_value(raw: str) -> str:
    """Decode a plain or ``=?base64?...?=`` MCP routing header value.

    Raises ``ValueError`` if the header uses encoded-word framing with invalid
    base64 or invalid UTF-8 bytes.
    """
    value = raw.strip()
    if value.startswith("=?") and value.endswith("?="):
        match = _ENCODED_WORD_RE.match(value)
        if not match:
            raise ValueError("Malformed encoded MCP header value")
        payload = match.group(1)
        try:
            decoded = base64.b64decode(payload, validate=True)
            return decoded.decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            raise ValueError("Invalid base64/UTF-8 MCP header value") from exc
    return value


class StdioMcpSupervisor:
    """Supervises a single stdio MCP child process with serialized RPC access.

    - Performs legacy ``initialize`` (``2025-06-18``) + ``notifications/initialized``
      once per child lifetime.
    - Caches ``tools/list`` until restart.
    - Serializes all requests with an ``asyncio.Lock`` and bounded timeouts.
    - Never auto-replays an in-flight request if the upstream disconnects; instead
      marks disconnected, rejects the call, and restarts lazily on the next request.
    """

    def __init__(
        self,
        command: str = DEFAULT_UPSTREAM_COMMAND,
        args: Sequence[str] = DEFAULT_UPSTREAM_ARGS,
        *,
        request_timeout: float = 120.0,
        startup_timeout: float = 30.0,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.command = command
        self.args = tuple(args)
        self.request_timeout = float(request_timeout)
        self.startup_timeout = float(startup_timeout)
        self._env = dict(env) if env is not None else None

        self._lock = asyncio.Lock()
        self._process: asyncio.subprocess.Process | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._next_id = 1
        self._initialized = False
        self._tools_cache: list[dict[str, Any]] | None = None
        self._upstream_instructions: str | None = None
        self._closed = False

    @property
    def is_ready(self) -> bool:
        return (
            not self._closed
            and self._initialized
            and self._process is not None
            and self._process.returncode is None
        )

    @property
    def tools_count(self) -> int:
        return len(self._tools_cache) if self._tools_cache is not None else 0

    @property
    def instructions(self) -> str:
        return self._upstream_instructions or DEFAULT_WORKIQ_INSTRUCTIONS

    def health_snapshot(self) -> dict[str, Any]:
        """Return safe, unauthenticated health metadata (never includes secrets/data)."""
        return {
            "status": "ok",
            "upstream_ready": self.is_ready,
            "tools_count": self.tools_count,
            "protocol_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
        }

    async def start(self) -> None:
        """Eagerly start the upstream child process and warm the tool cache."""
        async with self._lock:
            if self._closed:
                raise UpstreamDisconnectedError(-32000, "Bridge is shutting down")
            await self._ensure_ready_locked()

    async def list_tools(self, *, refresh: bool = False) -> list[dict[str, Any]]:
        """Return the upstream tool list, using the per-process cache when valid."""
        async with self._lock:
            await self._ensure_ready_locked()
            if self._tools_cache is None or refresh:
                result = await self._raw_request_locked(
                    "tools/list",
                    {},
                    timeout=self.request_timeout,
                )
                tools = result.get("tools", [])
                if not isinstance(tools, list):
                    raise UpstreamError(-32603, "Upstream tools/list returned invalid payload")
                self._tools_cache = copy.deepcopy(tools)
            return copy.deepcopy(self._tools_cache)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Proxy ``tools/call`` to upstream without replaying on mid-call crash."""
        async with self._lock:
            await self._ensure_ready_locked()
            params: dict[str, Any] = {
                "name": name,
                "arguments": arguments if arguments is not None else {},
            }
            result = await self._raw_request_locked(
                "tools/call",
                params,
                timeout=self.request_timeout,
            )
            return copy.deepcopy(result)

    async def close(self) -> None:
        """Gracefully terminate the upstream stdio process."""
        self._closed = True
        async with self._lock:
            await self._disconnect_locked()

    async def _ensure_ready_locked(self) -> None:
        if self._closed:
            raise UpstreamDisconnectedError(-32000, "Bridge is shutting down")
        if self.is_ready:
            return
        await self._spawn_and_handshake_locked()

    async def _spawn_and_handshake_locked(self) -> None:
        await self._disconnect_locked()
        env = dict(os.environ)
        if self._env is not None:
            env.update(self._env)

        logger.info("Starting upstream stdio MCP process: %s", self.command)
        try:
            process = await asyncio.create_subprocess_exec(
                self.command,
                *self.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=STDIO_LINE_LIMIT,
                env=env,
            )
        except OSError as exc:
            raise UpstreamDisconnectedError(
                -32000, f"Failed to spawn upstream MCP process: {exc}"
            ) from exc

        self._process = process
        self._stderr_task = asyncio.create_task(self._drain_stderr(process))

        try:
            init_result = await self._raw_request_locked(
                "initialize",
                {
                    "protocolVersion": DEFAULT_UPSTREAM_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
                timeout=self.startup_timeout,
            )
            instructions = init_result.get("instructions")
            if isinstance(instructions, str) and instructions.strip():
                self._upstream_instructions = instructions.strip()

            await self._send_notification_locked("notifications/initialized", {})
            self._initialized = True

            tools_result = await self._raw_request_locked(
                "tools/list",
                {},
                timeout=self.startup_timeout,
            )
            tools = tools_result.get("tools", [])
            if not isinstance(tools, list):
                raise UpstreamError(-32603, "Upstream tools/list returned invalid payload")
            self._tools_cache = copy.deepcopy(tools)
            logger.info("Upstream stdio MCP ready (%d tools)", len(self._tools_cache))
        except Exception:
            await self._disconnect_locked()
            raise

    async def _drain_stderr(self, process: asyncio.subprocess.Process) -> None:
        """Continuously discard stderr so the child process never blocks on a full pipe."""
        if process.stderr is None:
            return
        try:
            while True:
                chunk = await process.stderr.read(4096)
                if not chunk:
                    break
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            pass

    async def _disconnect_locked(self) -> None:
        self._initialized = False
        self._tools_cache = None

        process = self._process
        self._process = None

        stderr_task = self._stderr_task
        self._stderr_task = None

        if process is not None:
            if process.returncode is None:
                try:
                    if process.stdin is not None and not process.stdin.is_closing():
                        process.stdin.close()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(process.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    await process.wait()
            else:
                try:
                    await process.wait()
                except Exception:  # noqa: BLE001
                    pass

        if stderr_task is not None and not stderr_task.done():
            stderr_task.cancel()
            try:
                await stderr_task
            except asyncio.CancelledError:
                pass

    async def _send_notification_locked(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        process = self._process
        if process is None or process.stdin is None or process.returncode is not None:
            await self._disconnect_locked()
            raise UpstreamDisconnectedError(-32000, "Upstream MCP process is not running")

        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            process.stdin.write(encoded)
            await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            await self._disconnect_locked()
            raise UpstreamDisconnectedError(
                -32000, "Upstream MCP process disconnected while sending notification"
            ) from exc

    async def _raw_request_locked(
        self,
        method: str,
        params: dict[str, Any] | None,
        *,
        timeout: float,
    ) -> dict[str, Any]:
        process = self._process
        if (
            process is None
            or process.stdin is None
            or process.stdout is None
            or process.returncode is not None
        ):
            await self._disconnect_locked()
            raise UpstreamDisconnectedError(-32000, "Upstream MCP process is not running")

        req_id = self._next_id
        self._next_id += 1

        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            process.stdin.write(encoded)
            await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            await self._disconnect_locked()
            raise UpstreamDisconnectedError(
                -32000, "Upstream MCP process disconnected before request was delivered"
            ) from exc

        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout

        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                await self._disconnect_locked()
                raise UpstreamTimeoutError(
                    -32001, f"Upstream MCP request '{method}' timed out after {timeout:.0f}s"
                )
            try:
                line = await asyncio.wait_for(process.stdout.readline(), timeout=remaining)
            except asyncio.TimeoutError as exc:
                await self._disconnect_locked()
                raise UpstreamTimeoutError(
                    -32001, f"Upstream MCP request '{method}' timed out after {timeout:.0f}s"
                ) from exc
            except ValueError as exc:
                # StreamReader line limit exceeded.
                await self._disconnect_locked()
                raise UpstreamError(
                    -32603, "Upstream MCP response exceeded maximum line size"
                ) from exc

            if not line:
                await self._disconnect_locked()
                raise UpstreamDisconnectedError(
                    -32000, "Upstream MCP process closed stdout before responding"
                )

            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                continue

            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                logger.warning("Ignoring non-JSON line from upstream stdout")
                continue

            if not isinstance(message, dict):
                continue

            # Ignore server-initiated notifications.
            if "id" not in message:
                continue

            # If upstream sends a server-initiated request, decline it cleanly so it cannot hang.
            if "method" in message and "result" not in message and "error" not in message:
                reply = {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "error": {"code": -32601, "message": "Server-initiated requests not supported"},
                }
                try:
                    process.stdin.write(
                        (json.dumps(reply, separators=(",", ":")) + "\n").encode("utf-8")
                    )
                    await process.stdin.drain()
                except OSError:
                    pass
                continue

            if message.get("id") != req_id:
                continue

            if "error" in message and isinstance(message["error"], dict):
                err = message["error"]
                code = err.get("code", -32603)
                if not isinstance(code, int):
                    code = -32603
                err_msg = str(err.get("message", "Upstream MCP error"))
                raise UpstreamError(code, err_msg, err.get("data"))

            result = message.get("result")
            if isinstance(result, dict):
                return result
            return {"value": result}


@dataclass(frozen=True)
class HttpRpcResult:
    """Result returned by ``McpHttpBridge.handle_request`` for HTTP serialization."""

    status: int
    body: dict[str, Any] | None = None
    headers: dict[str, str] = field(default_factory=dict)


class McpHttpBridge:
    """Protocol adapter implementing MCP ``2026-07-28`` and legacy Streamable HTTP."""

    def __init__(
        self,
        supervisor: StdioMcpSupervisor,
        *,
        server_name: str = SERVER_NAME,
        server_version: str = SERVER_VERSION,
        ttl_ms: int = DEFAULT_TTL_MS,
        cache_scope: str = DEFAULT_CACHE_SCOPE,
    ) -> None:
        self.supervisor = supervisor
        self.server_name = server_name
        self.server_version = server_version
        self.ttl_ms = int(ttl_ms)
        self.cache_scope = cache_scope

    def _get_header(self, headers: Mapping[str, str], name: str) -> str | None:
        target = name.lower()
        for key, value in headers.items():
            if key.lower() == target:
                return value
        return None

    def _error_response(
        self,
        req_id: Any,
        code: int,
        message: str,
        *,
        data: Any = None,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpRpcResult:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return HttpRpcResult(
            status=status,
            body={"jsonrpc": "2.0", "id": req_id, "error": err},
            headers=dict(extra_headers or {}),
        )

    def _result_response(
        self,
        req_id: Any,
        result: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpRpcResult:
        return HttpRpcResult(
            status=200,
            body={"jsonrpc": "2.0", "id": req_id, "result": result},
            headers=dict(extra_headers or {}),
        )

    async def handle_request(
        self,
        body: Any,
        headers: Mapping[str, str],
    ) -> HttpRpcResult:
        """Process a parsed JSON-RPC body and HTTP headers for ``POST /mcp``."""
        if not isinstance(body, dict):
            return self._error_response(None, -32600, "Invalid Request: expected JSON object", status=400)

        method = body.get("method")
        if not isinstance(method, str) or not method:
            return self._error_response(
                body.get("id"),
                -32600,
                "Invalid Request: missing method",
                status=400,
            )

        params = body.get("params")
        if params is not None and not isinstance(params, dict):
            return self._error_response(
                body.get("id"),
                -32602,
                "Invalid params: expected JSON object",
                status=400,
            )
        params_dict: dict[str, Any] = params if isinstance(params, dict) else {}

        header_version_raw = self._get_header(headers, "MCP-Protocol-Version")
        header_version = header_version_raw.strip() if header_version_raw else None
        if header_version is not None and header_version not in ALL_ACCEPTED_VERSIONS:
            return self._error_response(
                body.get("id"),
                -32600,
                f"Unsupported MCP-Protocol-Version: {header_version}",
                status=400,
            )

        meta = params_dict.get("_meta")
        meta_version = (
            meta.get(META_PROTOCOL_VERSION)
            if isinstance(meta, dict) and isinstance(meta.get(META_PROTOCOL_VERSION), str)
            else None
        )

        is_modern = (
            header_version == PROTOCOL_2026
            or meta_version == PROTOCOL_2026
            or method == "server/discover"
        )

        has_id = "id" in body
        req_id = body.get("id")

        if is_modern:
            resp_headers = {"MCP-Protocol-Version": PROTOCOL_2026}
            mismatch = self._validate_modern_routing_headers(method, params_dict, headers)
            if mismatch is not None:
                return self._error_response(
                    req_id,
                    ROUTING_HEADER_MISMATCH_CODE,
                    mismatch,
                    extra_headers=resp_headers,
                )
            if not has_id:
                return HttpRpcResult(status=202, body=None, headers=resp_headers)
            return await self._handle_modern_method(req_id, method, params_dict, resp_headers)

        # Legacy handshake mode (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05)
        legacy_headers: dict[str, str] = {}
        if header_version:
            legacy_headers["MCP-Protocol-Version"] = header_version
        incoming_session = self._get_header(headers, "Mcp-Session-Id")
        if incoming_session:
            legacy_headers["Mcp-Session-Id"] = incoming_session

        if not has_id:
            return HttpRpcResult(status=202, body=None, headers=legacy_headers)

        return await self._handle_legacy_method(req_id, method, params_dict, legacy_headers)

    def _validate_modern_routing_headers(
        self,
        method: str,
        params: dict[str, Any],
        headers: Mapping[str, str],
    ) -> str | None:
        mcp_method_raw = self._get_header(headers, "Mcp-Method")
        if mcp_method_raw is not None:
            try:
                mcp_method = decode_mcp_header_value(mcp_method_raw)
            except ValueError as exc:
                return f"Invalid Mcp-Method header: {exc}"
            if mcp_method != method:
                return (
                    f"Routing header mismatch: Mcp-Method '{mcp_method}' "
                    f"does not match body method '{method}'"
                )

        if method == "tools/call":
            mcp_name_raw = self._get_header(headers, "Mcp-Name")
            if mcp_name_raw is not None:
                try:
                    mcp_name = decode_mcp_header_value(mcp_name_raw)
                except ValueError as exc:
                    return f"Invalid Mcp-Name header: {exc}"
                body_name = params.get("name")
                if not isinstance(body_name, str) or mcp_name != body_name:
                    return (
                        f"Routing header mismatch: Mcp-Name '{mcp_name}' "
                        f"does not match params.name"
                    )
        return None

    async def _handle_modern_method(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
        resp_headers: dict[str, str],
    ) -> HttpRpcResult:
        if method == "server/discover":
            result = {
                "resultType": "complete",
                "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                "capabilities": {"tools": {"listChanged": False}},
                "instructions": self.supervisor.instructions,
                "ttlMs": self.ttl_ms,
                "cacheScope": self.cache_scope,
                "_meta": {
                    META_SERVER_INFO: {
                        "name": self.server_name,
                        "version": self.server_version,
                    }
                },
            }
            return self._result_response(req_id, result, extra_headers=resp_headers)

        if method == "ping":
            return self._result_response(
                req_id, {"resultType": "complete"}, extra_headers=resp_headers
            )

        if method == "tools/list":
            try:
                tools = await self.supervisor.list_tools()
            except UpstreamError as exc:
                return self._error_response(
                    req_id, exc.code, exc.message, data=exc.data, extra_headers=resp_headers
                )
            return self._result_response(
                req_id,
                {
                    "tools": tools,
                    "resultType": "complete",
                    "ttlMs": self.ttl_ms,
                    "cacheScope": self.cache_scope,
                },
                extra_headers=resp_headers,
            )

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return self._error_response(
                    req_id,
                    -32602,
                    "Invalid params: tools/call requires string 'name'",
                    extra_headers=resp_headers,
                )
            arguments = params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return self._error_response(
                    req_id,
                    -32602,
                    "Invalid params: 'arguments' must be a JSON object",
                    extra_headers=resp_headers,
                )
            try:
                upstream_result = await self.supervisor.call_tool(tool_name, arguments or {})
            except UpstreamError as exc:
                return self._error_response(
                    req_id, exc.code, exc.message, data=exc.data, extra_headers=resp_headers
                )
            result = dict(upstream_result)
            result["resultType"] = "complete"
            return self._result_response(req_id, result, extra_headers=resp_headers)

        return self._error_response(
            req_id,
            -32601,
            f"Method not found: {method}",
            extra_headers=resp_headers,
        )

    async def _handle_legacy_method(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
        resp_headers: dict[str, str],
    ) -> HttpRpcResult:
        if method == "initialize":
            requested = params.get("protocolVersion")
            if isinstance(requested, str) and requested in LEGACY_PROTOCOL_VERSIONS:
                negotiated = requested
            else:
                negotiated = DEFAULT_LEGACY_VERSION
            session_id = secrets.token_hex(16)
            headers = dict(resp_headers)
            headers["Mcp-Session-Id"] = session_id
            headers["MCP-Protocol-Version"] = negotiated
            result = {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version,
                },
                "instructions": self.supervisor.instructions,
            }
            return self._result_response(req_id, result, extra_headers=headers)

        if method == "ping":
            return self._result_response(req_id, {}, extra_headers=resp_headers)

        if method == "tools/list":
            try:
                tools = await self.supervisor.list_tools()
            except UpstreamError as exc:
                return self._error_response(
                    req_id, exc.code, exc.message, data=exc.data, extra_headers=resp_headers
                )
            return self._result_response(req_id, {"tools": tools}, extra_headers=resp_headers)

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return self._error_response(
                    req_id,
                    -32602,
                    "Invalid params: tools/call requires string 'name'",
                    extra_headers=resp_headers,
                )
            arguments = params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return self._error_response(
                    req_id,
                    -32602,
                    "Invalid params: 'arguments' must be a JSON object",
                    extra_headers=resp_headers,
                )
            try:
                upstream_result = await self.supervisor.call_tool(tool_name, arguments or {})
            except UpstreamError as exc:
                return self._error_response(
                    req_id, exc.code, exc.message, data=exc.data, extra_headers=resp_headers
                )
            clean_result = {
                key: value
                for key, value in upstream_result.items()
                if key not in _MODERN_ONLY_RESULT_KEYS
            }
            return self._result_response(req_id, clean_result, extra_headers=resp_headers)

        return self._error_response(
            req_id,
            -32601,
            f"Method not found: {method}",
            extra_headers=resp_headers,
        )
