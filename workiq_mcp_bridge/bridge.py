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
import time
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from workiq_mcp_bridge.node_runtime import NodeRuntimeError, resolve_node_executable
from workiq_mcp_bridge.tokens import (
    READ_ONLY_TOOLS_PRESET,
    TOKENS_ENV_VAR,
    TOKENS_FILE_ENV_VAR,
)

logger = logging.getLogger("workiq_mcp_bridge")

SERVER_NAME = "workiq-mcp-bridge"
SERVER_VERSION = "0.2.3"
UPSTREAM_TERMINATE_TIMEOUT = 1.0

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
AUTH_REQUIRED_CODE = -32002
STDIO_LINE_LIMIT = 16 * 1024 * 1024  # 16 MiB for large Graph/WorkIQ payloads
STDERR_RING_MAX_LINES = 30
STDERR_LINE_MAX_CHARS = 400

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
_HEALTH_LAST_ERROR_FIELDS: tuple[str, ...] = (
    "code",
    "error_code",
    "kind",
    "auth_required",
    "message",
    "remedy",
    "timestamp",
)
_NODE_ERROR_CODES: frozenset[str] = frozenset({"node_missing", "node_broken"})

SCHEMA_DROP_UNKNOWN_TOOL_REASON = "schema_drop_unknown_tool"
SCHEMA_DROP_EMPTY_TOOLS_REASON = "schema_drop_empty_tools"
DEFAULT_TOOLS_CACHE_TTL = 60.0
DEFAULT_RESTART_BACKOFF_BASE = 1.0
DEFAULT_RESTART_BACKOFF_MAX = 60.0
DEFAULT_RESTART_MAX_CONSECUTIVE = 5

RETRY_SAFE_TOOLS: frozenset[str] = READ_ONLY_TOOLS_PRESET

_UNKNOWN_TOOL_RE = re.compile(
    r"(?:\bunknown\s+tool\b|\btool\b[^.\n]{0,80}\bnot\s+found\b|\bno\s+such\s+tool\b)",
    re.IGNORECASE,
)


def _log_token(value: Any, *, max_len: int = 128) -> str:
    """Return a bounded string suitable for ``%r`` audit/request logging."""
    text = value if isinstance(value, str) else str(value)
    return text[:max_len]


def is_unknown_tool_error(
    code: int,
    message: str,
    *,
    tool_name: str | None = None,
) -> bool:
    """Return True when a JSON-RPC error indicates an unregistered/unknown tool."""
    if code != -32602:
        return False
    text = message or ""
    if not _UNKNOWN_TOOL_RE.search(text):
        return False
    if tool_name is not None:
        if not tool_name:
            return False
        pattern = rf"(?<![A-Za-z0-9_-]){re.escape(tool_name)}(?![A-Za-z0-9_-])"
        if not re.search(pattern, text, re.IGNORECASE):
            return False
    return True


def _safe_lexists(path: str) -> bool:
    try:
        return os.path.lexists(path)
    except (OSError, ValueError):
        return False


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


class UpstreamAuthRequiredError(UpstreamError):
    """Raised when the upstream server requires interactive re-authentication."""


_WORKIQ_AUTH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAADSTS\d+\b", re.IGNORECASE),
    re.compile(r"\b530084\b"),
    re.compile(
        r"\b(?:interaction_required|login_required|consent_required|invalid_grant)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bInvalidAuthenticationToken\b", re.IGNORECASE),
    re.compile(r"\bworkiq\s+auth\s+login\b", re.IGNORECASE),
    re.compile(
        r"\b(?:re-?auth(?:enticat\w*)?|authentication\s+(?:required|failed|expired)|"
        r"token\s+(?:expired|invalid|protection))\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:no\s+(?:cached\s+)?account|sign\s+in\s+(?:again|required)|"
        r"accept[\s_-]eula|eula\s+(?:not\s+accepted|required))\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bMsal(?:UiRequired|Client|Service)Exception\b", re.IGNORECASE),
)


def is_workiq_upstream(command: str, args: Sequence[str]) -> bool:
    """Return True when the configured upstream stdio server is WorkIQ."""
    cmd_name = os.path.basename(command).lower()
    if cmd_name in ("workiq", "workiq.exe", "workiq.cmd"):
        return True
    for arg in args:
        norm = arg.replace("\\", "/").lower()
        base = os.path.basename(norm)
        if base in ("workiq", "workiq.exe", "workiq.cmd", "workiq.js", "workiq.mjs"):
            return True
        if "@microsoft/workiq" in norm:
            return True
    return False


def extract_workiq_account(args: Sequence[str]) -> str | None:
    """Extract ``--account <email>`` from WorkIQ CLI arguments when present."""
    for idx, arg in enumerate(args):
        if arg == "--account" and idx + 1 < len(args):
            candidate = args[idx + 1].strip()
            return candidate or None
        if arg.startswith("--account="):
            candidate = arg.split("=", 1)[1].strip()
            return candidate or None
    return None


def workiq_reauth_remedy(account: str | None = None) -> str:
    """Return an actionable operator remedy for WorkIQ interactive re-authentication."""
    acct_flag = f" --account {account}" if account else ""
    return (
        f"WorkIQ needs interactive re-authentication. Run `workiq auth login{acct_flag}` "
        "in your work browser profile (if Token Protection 530084 appears, sign in via "
        "Edge/Safari with Platform SSO), then retry."
    )


def detect_workiq_auth_text(text: str) -> str | None:
    """Return a concise excerpt if ``text`` indicates WorkIQ re-authentication is required."""
    if not text:
        return None
    for pattern in _WORKIQ_AUTH_PATTERNS:
        if pattern.search(text):
            cleaned = " ".join(text.split())
            return cleaned[:300]
    return None


def detect_workiq_result_auth_issue(result: dict[str, Any]) -> str | None:
    """Inspect a WorkIQ MCP ``tools/call`` result for authentication failures."""
    chunks: list[str] = []
    is_error = bool(result.get("isError"))

    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text = str(item.get("text") or "").strip()
                if text:
                    chunks.append(text)

    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        entries: list[dict[str, Any]] = []
        raw_results = structured.get("results")
        if isinstance(raw_results, list):
            entries = [e for e in raw_results if isinstance(e, dict)]
        elif "statusCode" in structured:
            entries = [structured]

        if entries and all(int(e.get("statusCode") or 0) == 401 for e in entries):
            err_detail = json.dumps(entries[0].get("error") or entries[0])[:300]
            return f"Graph HTTP 401 Unauthorized: {err_detail}"

        for entry in entries:
            status = int(entry.get("statusCode") or 0)
            if status in (401, 403) and entry.get("error"):
                match = detect_workiq_auth_text(json.dumps(entry["error"]))
                if match:
                    return f"Graph HTTP {status}: {match}"

        if is_error:
            chunks.append(json.dumps(structured))

    if is_error:
        combined = " ".join(chunks)
        match = detect_workiq_auth_text(combined)
        if match:
            return match

    return None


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
        except Exception as exc:
            raise ValueError("Invalid base64/UTF-8 MCP header value") from exc
    return value


class StdioMcpSupervisor:
    """Supervises a single stdio MCP child process with serialized RPC access.

    - Performs legacy ``initialize`` (``2025-06-18``) + ``notifications/initialized``
      once per child lifetime.
    - Caches ``tools/list`` with a bounded TTL until expiry or restart.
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
        strip_env_vars: Sequence[str] | None = None,
        node_error_cooldown: float = 2.0,
        tools_cache_ttl: float = DEFAULT_TOOLS_CACHE_TTL,
        restart_backoff_base: float = DEFAULT_RESTART_BACKOFF_BASE,
        restart_backoff_max: float = DEFAULT_RESTART_BACKOFF_MAX,
        restart_max_consecutive: int = DEFAULT_RESTART_MAX_CONSECUTIVE,
    ) -> None:
        self.command = command
        self.args = tuple(args)
        self.request_timeout = float(request_timeout)
        self.startup_timeout = float(startup_timeout)
        self._env = dict(env) if env is not None else None
        self._strip_env_vars: set[str] = {TOKENS_ENV_VAR, TOKENS_FILE_ENV_VAR}
        if strip_env_vars:
            self.add_stripped_env_vars(strip_env_vars)
        self._node_error_cooldown = max(0.0, float(node_error_cooldown))
        self._tools_cache_ttl = max(0.0, float(tools_cache_ttl))
        self._restart_backoff_base = max(0.0, float(restart_backoff_base))
        self._restart_backoff_max = max(
            self._restart_backoff_base, float(restart_backoff_max)
        )
        self._restart_max_consecutive = max(0, int(restart_max_consecutive))

        self._lock = asyncio.Lock()
        self._process: asyncio.subprocess.Process | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_lines: deque[str] = deque(maxlen=STDERR_RING_MAX_LINES)
        self._next_id = 1
        self._initialized = False
        self._tools_cache: list[dict[str, Any]] | None = None
        self._tools_cache_fetched_at: float = 0.0
        self._known_tool_names: set[str] = set()
        self._upstream_instructions: str | None = None
        self._closed = False
        self._is_workiq = is_workiq_upstream(command, args)
        self._workiq_account = extract_workiq_account(args) if self._is_workiq else None
        self._auth_required = False
        self._last_error: dict[str, Any] | None = None
        self._node_source: str | None = None
        self._node_fallback = False
        self._node_version: str | None = None
        self._last_node_error: NodeRuntimeError | None = None
        self._last_node_command_existed = False
        self._node_retry_after = 0.0
        self._upstream_restarts = 0
        self._last_restart_reason: str | None = None
        self._consecutive_schema_restarts = 0
        self._next_schema_restart_at = 0.0
        self._schema_recovery_decay_at = 0.0
        self._restart_circuit_open = False
        self._degraded_schema_tools: set[str] = set()
        self._degraded_empty_schema = False

    def add_stripped_env_vars(self, env_vars: Sequence[str]) -> None:
        """Register additional environment variable names to strip from child processes."""
        for var in env_vars:
            if isinstance(var, str) and var.strip():
                self._strip_env_vars.add(var.strip())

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

    @property
    def upstream_restarts(self) -> int:
        return self._upstream_restarts

    @property
    def last_restart_reason(self) -> str | None:
        return self._last_restart_reason

    @property
    def restart_circuit_open(self) -> bool:
        return self._restart_circuit_open

    def _stderr_tail(self, limit: int = 5) -> list[str]:
        if not self._stderr_lines:
            return []
        return list(self._stderr_lines)[-limit:]

    def _record_error(
        self,
        *,
        code: int,
        message: str,
        auth_required: bool = False,
        remedy: str | None = None,
        error_code: str | None = None,
        kind: str | None = None,
    ) -> dict[str, Any]:
        if auth_required:
            self._auth_required = True
        entry: dict[str, Any] = {
            "code": code,
            "message": message[:400],
            "auth_required": auth_required,
            "timestamp": round(time.time(), 3),
        }
        if error_code:
            entry["error_code"] = error_code
        if kind:
            entry["kind"] = kind
        if remedy:
            entry["remedy"] = remedy
        self._last_error = entry
        return entry

    def _clear_error(self) -> None:
        self._auth_required = False
        self._last_error = None

    def _build_workiq_auth_error(self, detail: str) -> UpstreamAuthRequiredError:
        tail = self._stderr_tail(5)
        remedy = workiq_reauth_remedy(self._workiq_account)
        safe_remedy = workiq_reauth_remedy(None)
        message = f"WorkIQ re-authentication required: {detail}. {remedy}"
        self._record_error(
            code=AUTH_REQUIRED_CODE,
            message="WorkIQ re-authentication required.",
            auth_required=True,
            remedy=safe_remedy,
            kind="auth_required",
        )
        logger.error("WorkIQ re-authentication required: %s", detail)
        if tail:
            logger.error("WorkIQ auth stderr tail: %s", " | ".join(tail))
        data: dict[str, Any] = {
            "auth_required": True,
            "detail": detail,
            "remedy": remedy,
        }
        if tail:
            data["stderr_tail"] = tail
        return UpstreamAuthRequiredError(AUTH_REQUIRED_CODE, message, data=data)

    def health_snapshot(self) -> dict[str, Any]:
        """Return safe, unauthenticated health metadata (never includes secrets/data/paths)."""
        snapshot: dict[str, Any] = {
            "status": "ok",
            "upstream_ready": self.is_ready,
            "tools_count": self.tools_count,
            "protocol_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
        }
        if self._node_source is not None:
            snapshot["node_source"] = self._node_source
        if self._node_fallback:
            snapshot["node_fallback"] = True
        if self._node_version is not None:
            snapshot["node_version"] = self._node_version
        if self._upstream_restarts > 0:
            snapshot["upstream_restarts"] = self._upstream_restarts
        if self._last_restart_reason is not None:
            snapshot["last_restart_reason"] = self._last_restart_reason
        if self._restart_circuit_open:
            snapshot["restart_circuit_open"] = True
        if self._auth_required:
            snapshot["auth_required"] = True
        if self._last_error is not None:
            snapshot["last_error"] = {
                key: copy.deepcopy(self._last_error[key])
                for key in _HEALTH_LAST_ERROR_FIELDS
                if key in self._last_error
            }
        return snapshot

    def _record_tools_cache_locked(
        self,
        tools: list[dict[str, Any]],
        *,
        authoritative: bool = False,
    ) -> None:
        tool_names = {
            t["name"]
            for t in tools
            if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]
        }
        if tool_names:
            if authoritative:
                # Fresh post-handshake baseline: replace known names so tools
                # intentionally removed upstream do not trigger infinite restarts.
                self._known_tool_names = set(tool_names)
            else:
                # Ordinary TTL refresh / probe: preserve prior known tools so partial
                # schema loss does not erase the baseline before recovery triggers.
                self._known_tool_names.update(tool_names)
            self._tools_cache = copy.deepcopy(tools)
            self._tools_cache_fetched_at = time.monotonic()
        elif self._known_tool_names:
            # Previously exposed tools, now dropped to 0: avoid pinning an empty cache.
            self._tools_cache = None
            self._tools_cache_fetched_at = 0.0
        else:
            self._tools_cache = []
            self._tools_cache_fetched_at = time.monotonic()

    def _cached_tool_names_locked(self) -> set[str]:
        if not self._tools_cache:
            return set()
        return {
            t["name"]
            for t in self._tools_cache
            if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]
        }

    def _is_tools_cache_fresh_locked(self) -> bool:
        if self._tools_cache is None:
            return False
        if self._tools_cache_ttl <= 0.0:
            return False
        return (time.monotonic() - self._tools_cache_fetched_at) < self._tools_cache_ttl

    def _record_schema_healthy_locked(self) -> None:
        self._consecutive_schema_restarts = 0
        self._next_schema_restart_at = 0.0
        self._schema_recovery_decay_at = 0.0
        self._restart_circuit_open = False
        self._degraded_schema_tools.clear()
        self._degraded_empty_schema = False

    def _maybe_decay_schema_recovery_locked(self, now: float) -> None:
        if (
            self._consecutive_schema_restarts > 0
            and self._restart_backoff_max > 0.0
            and self._schema_recovery_decay_at > 0.0
            and now >= self._schema_recovery_decay_at
        ):
            self._record_schema_healthy_locked()

    def _advance_schema_backoff_locked(self, now: float) -> float:
        self._consecutive_schema_restarts += 1
        if self._consecutive_schema_restarts >= self._restart_max_consecutive:
            self._restart_circuit_open = True
            delay = self._restart_backoff_max
        else:
            self._restart_circuit_open = False
            delay = min(
                self._restart_backoff_base * (2 ** (self._consecutive_schema_restarts - 1)),
                self._restart_backoff_max,
            )
        self._next_schema_restart_at = now + delay
        self._schema_recovery_decay_at = (
            self._next_schema_restart_at + self._restart_backoff_max
            if self._restart_backoff_max > 0.0
            else 0.0
        )
        return delay

    def _is_schema_drop_tool_error(self, tool_name: str, exc: UpstreamError) -> bool:
        if isinstance(
            exc,
            (UpstreamDisconnectedError, UpstreamTimeoutError, UpstreamAuthRequiredError),
        ):
            return False
        if not is_unknown_tool_error(exc.code, exc.message, tool_name=tool_name):
            return False
        return tool_name in self._known_tool_names

    async def _attempt_schema_recovery_locked(self, reason: str) -> bool:
        """Perform a bounded, single-flight upstream restart on schema drop.

        Must be called while holding ``self._lock`` so concurrent callers share
        one restart without duplicating child processes.
        """
        if self._closed or self._restart_max_consecutive <= 0:
            return False

        now = time.monotonic()
        self._maybe_decay_schema_recovery_locked(now)
        if now < self._next_schema_restart_at:
            remaining = self._next_schema_restart_at - now
            logger.warning(
                "Upstream schema drop (%s) detected during restart backoff/circuit cooldown "
                "(%.2fs remaining, consecutive=%d); skipping restart",
                reason,
                remaining,
                self._consecutive_schema_restarts,
            )
            return False

        self._upstream_restarts += 1
        self._last_restart_reason = reason
        delay = self._advance_schema_backoff_locked(now)

        logger.warning(
            "Upstream schema drop detected (%s); restarting upstream "
            "(restart #%d, consecutive=%d/%d, next_backoff=%.2fs)",
            reason,
            self._upstream_restarts,
            self._consecutive_schema_restarts,
            self._restart_max_consecutive,
            delay,
        )
        await self._spawn_and_handshake_locked()
        return True

    async def start(self) -> None:
        """Eagerly start the upstream child process and warm the tool cache."""
        async with self._lock:
            if self._closed:
                raise UpstreamDisconnectedError(-32000, "Bridge is shutting down")
            await self._ensure_ready_locked()

    async def list_tools(self, *, refresh: bool = False) -> list[dict[str, Any]]:
        """Return the upstream tool list, refreshing when the bounded TTL expires."""
        async with self._lock:
            await self._ensure_ready_locked()
            if refresh or not self._is_tools_cache_fresh_locked():
                result = await self._raw_request_locked(
                    "tools/list",
                    {},
                    timeout=self.request_timeout,
                )
                tools = result.get("tools", [])
                if not isinstance(tools, list):
                    raise UpstreamError(-32603, "Upstream tools/list returned invalid payload")
                if not tools and self._known_tool_names:
                    self._degraded_empty_schema = True
                    restarted = await self._attempt_schema_recovery_locked(
                        SCHEMA_DROP_EMPTY_TOOLS_REASON
                    )
                    if restarted and self._tools_cache:
                        self._degraded_empty_schema = False
                        if not self._degraded_schema_tools:
                            self._record_schema_healthy_locked()
                        return copy.deepcopy(self._tools_cache)
                    self._tools_cache = None
                    self._tools_cache_fetched_at = 0.0
                    self._record_error(
                        code=-32000,
                        message="Upstream MCP tool schema dropped to empty and did not recover.",
                        kind=SCHEMA_DROP_EMPTY_TOOLS_REASON,
                    )
                    raise UpstreamError(
                        -32000,
                        "Upstream MCP tool schema dropped to empty and did not recover",
                    )
                self._record_tools_cache_locked(tools)
                if tools:
                    self._degraded_empty_schema = False
                    if not self._degraded_schema_tools:
                        self._record_schema_healthy_locked()
            return copy.deepcopy(self._tools_cache or [])

    async def _probe_tool_present_locked(
        self,
        name: str,
        original_exc: UpstreamError,
    ) -> bool:
        """Probe live upstream ``tools/list`` to verify whether ``name`` disappeared."""
        try:
            probe_result = await self._raw_request_locked(
                "tools/list",
                {},
                timeout=self.request_timeout,
            )
        except (
            UpstreamDisconnectedError,
            UpstreamTimeoutError,
            UpstreamAuthRequiredError,
        ):
            raise
        except UpstreamError:
            raise original_exc from None

        probe_tools = probe_result.get("tools", [])
        if not isinstance(probe_tools, list):
            raise original_exc from None

        probe_names = {
            t["name"]
            for t in probe_tools
            if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]
        }
        if name in probe_names:
            self._record_tools_cache_locked(probe_tools)
            return True
        return False

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Proxy ``tools/call`` to upstream without replaying on mid-call crash.

        If upstream replies with JSON-RPC ``-32602`` naming the requested tool as
        unknown for a previously known tool, verify absence via a live ``tools/list``
        probe before performing a bounded single-flight restart. After restart,
        automatically retry ONLY explicitly retry-safe read-only tools that appear in
        the fresh ``tools/list``; mutating tools are never replayed.
        """
        async with self._lock:
            await self._ensure_ready_locked()
            params: dict[str, Any] = {
                "name": name,
                "arguments": arguments if arguments is not None else {},
            }
            try:
                result = await self._raw_request_locked(
                    "tools/call",
                    params,
                    timeout=self.request_timeout,
                )
            except UpstreamError as exc:
                if not self._is_schema_drop_tool_error(name, exc):
                    raise
                if await self._probe_tool_present_locked(name, exc):
                    raise

                self._degraded_schema_tools.add(name)
                restarted = await self._attempt_schema_recovery_locked(
                    SCHEMA_DROP_UNKNOWN_TOOL_REASON
                )
                if not restarted:
                    raise

                fresh_names = self._cached_tool_names_locked()
                if name not in fresh_names or name not in RETRY_SAFE_TOOLS:
                    raise

                result = await self._raw_request_locked(
                    "tools/call",
                    params,
                    timeout=self.request_timeout,
                )

            if self._is_workiq:
                auth_issue = detect_workiq_result_auth_issue(result)
                if auth_issue is not None:
                    raise self._build_workiq_auth_error(auth_issue)

            if name in self._degraded_schema_tools:
                self._degraded_schema_tools.discard(name)
                if not self._degraded_schema_tools and not self._degraded_empty_schema:
                    self._record_schema_healthy_locked()
            else:
                self._maybe_decay_schema_recovery_locked(time.monotonic())
            self._clear_error()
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
        now = time.monotonic()
        if self._consecutive_schema_restarts > 0 and now < self._next_schema_restart_at:
            remaining = self._next_schema_restart_at - now
            logger.warning(
                "Upstream recovery in cooldown after failed handshake "
                "(%.2fs remaining, consecutive=%d); skipping respawn",
                remaining,
                self._consecutive_schema_restarts,
            )
            raise UpstreamDisconnectedError(
                -32000,
                f"Upstream MCP recovery in cooldown ({remaining:.1f}s remaining)",
                data={"retry_after_seconds": round(remaining, 2)},
            )
        retrying_recovery = self._consecutive_schema_restarts > 0
        if retrying_recovery:
            self._upstream_restarts += 1
        try:
            await self._spawn_and_handshake_locked()
        except Exception:
            if retrying_recovery and self._restart_max_consecutive > 0:
                self._advance_schema_backoff_locked(time.monotonic())
            raise

    def _record_node_resolution_failure(self, exc: NodeRuntimeError) -> UpstreamDisconnectedError:
        self._node_source = "missing" if exc.code == "node_missing" else "broken"
        self._node_fallback = False
        self._node_version = None
        self._last_node_error = exc
        self._last_node_command_existed = _safe_lexists(self.command)
        self._node_retry_after = time.monotonic() + self._node_error_cooldown
        self._record_error(
            code=-32000,
            message=exc.message,
            auth_required=False,
            remedy=exc.remedy,
            error_code=exc.code,
            kind="node_runtime",
        )
        return UpstreamDisconnectedError(
            -32000,
            exc.message,
            data={"error_code": exc.code, "remedy": exc.remedy},
        )

    async def _resolve_spawn_command_locked(self) -> str:
        now = time.monotonic()
        if (
            self._last_node_error is not None
            and now < self._node_retry_after
            and _safe_lexists(self.command) == self._last_node_command_existed
        ):
            exc = self._last_node_error
            raise UpstreamDisconnectedError(
                -32000,
                exc.message,
                data={"error_code": exc.code, "remedy": exc.remedy},
            ) from exc

        try:
            selection = await asyncio.to_thread(
                resolve_node_executable,
                self.command,
                allow_path=False,
            )
        except NodeRuntimeError as exc:
            logger.error("Node.js runtime resolution failed (%s): %s", exc.code, exc.message)
            raise self._record_node_resolution_failure(exc) from exc
        except Exception as exc:
            logger.exception("Unexpected error resolving Node.js runtime")
            safe_exc = NodeRuntimeError(
                "node_broken",
                "Failed to resolve configured Node.js runtime.",
                remedy=(
                    "Verify the configured Node.js executable and permissions, "
                    "or install Node.js 22 LTS or newer."
                ),
            )
            raise self._record_node_resolution_failure(safe_exc) from exc

        self._last_node_error = None
        self._node_retry_after = 0.0
        if selection.source == "passthrough":
            self._node_source = None
            self._node_fallback = False
            self._node_version = None
        elif selection.source == "configured":
            self._node_source = "configured"
            self._node_fallback = False
            self._node_version = selection.version
        else:
            self._node_source = "host_fallback"
            self._node_fallback = True
            self._node_version = selection.version
            logger.warning(
                "Configured Node.js executable missing; falling back to trusted host Node.js v%s",
                selection.version,
            )
        return selection.path

    def _build_child_env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self._env is not None:
            env.update(self._env)
        if os.name == "nt":
            strip_upper = {name.upper() for name in self._strip_env_vars}
            for key in [k for k in env if k.upper() in strip_upper]:
                env.pop(key, None)
        else:
            for key in self._strip_env_vars:
                env.pop(key, None)
        return env

    async def _spawn_and_handshake_locked(self) -> None:
        await self._disconnect_locked()
        self._stderr_lines.clear()
        env = self._build_child_env()

        spawn_command = await self._resolve_spawn_command_locked()

        logger.info("Starting upstream stdio MCP process: %s", spawn_command)
        try:
            process = await asyncio.create_subprocess_exec(
                spawn_command,
                *self.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=STDIO_LINE_LIMIT,
                env=env,
            )
        except OSError as exc:
            logger.error("Failed to spawn upstream MCP process (%s): %s", type(exc).__name__, exc)
            safe_reason = os.strerror(exc.errno) if exc.errno else type(exc).__name__
            safe_msg = f"Failed to spawn upstream MCP process: {safe_reason}"
            self._record_error(code=-32000, message=safe_msg, kind="spawn_failed")
            raise UpstreamDisconnectedError(-32000, safe_msg) from exc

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
            self._record_tools_cache_locked(tools, authoritative=True)
            if (
                self._last_error is not None
                and self._last_error.get("error_code") in _NODE_ERROR_CODES
            ):
                self._last_error = None
            logger.info("Upstream stdio MCP ready (%d tools)", len(tools))
        except Exception:
            await self._disconnect_locked()
            raise

    async def _drain_stderr(self, process: asyncio.subprocess.Process) -> None:
        """Continuously drain stderr into a bounded diagnostic ring buffer."""
        if process.stderr is None:
            return
        buf = ""
        try:
            while True:
                chunk = await process.stderr.read(4096)
                if not chunk:
                    break
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    raw_line, buf = buf.split("\n", 1)
                    cleaned = " ".join(raw_line.split())[:STDERR_LINE_MAX_CHARS]
                    if cleaned:
                        self._stderr_lines.append(cleaned)
                        if self._is_workiq and detect_workiq_auth_text(cleaned):
                            logger.warning("WorkIQ auth stderr: %s", cleaned)
            if buf.strip():
                cleaned = " ".join(buf.split())[:STDERR_LINE_MAX_CHARS]
                self._stderr_lines.append(cleaned)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.debug("Stderr drain stopped: %s", exc)

    async def _disconnect_locked(self) -> None:
        self._initialized = False
        self._tools_cache = None
        self._tools_cache_fetched_at = 0.0

        process = self._process
        self._process = None

        stderr_task = self._stderr_task
        self._stderr_task = None

        if process is not None:
            if process.returncode is None:
                try:
                    if process.stdin is not None and not process.stdin.is_closing():
                        process.stdin.close()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Ignoring error closing upstream stdin: %s", exc)
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(process.wait(), timeout=UPSTREAM_TERMINATE_TIMEOUT)
                except TimeoutError:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    await process.wait()
            else:
                try:
                    await process.wait()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Ignoring error waiting on exited upstream process: %s", exc)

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

    async def _raise_timeout_locked(self, method: str, timeout: float) -> None:
        tail = self._stderr_tail(5)
        stderr_joined = "\n".join(tail)
        if tail:
            logger.warning(
                "Upstream MCP request '%s' timed out after %.0fs; stderr tail: %s",
                method,
                timeout,
                " | ".join(tail),
            )
        await self._disconnect_locked()
        if self._is_workiq:
            auth_match = detect_workiq_auth_text(stderr_joined)
            if auth_match is not None:
                raise self._build_workiq_auth_error(
                    f"timed out during '{method}' ({auth_match})"
                )
            if method == "tools/call":
                remedy = workiq_reauth_remedy(self._workiq_account)
                safe_remedy = workiq_reauth_remedy(None)
                msg = (
                    f"Upstream MCP request '{method}' timed out after {timeout:.0f}s "
                    f"(WorkIQ may be waiting on interactive sign-in). {remedy}"
                )
                safe_msg = (
                    f"Upstream MCP request '{method}' timed out after {timeout:.0f}s "
                    "(WorkIQ may be waiting on interactive sign-in)."
                )
                self._record_error(
                    code=-32001,
                    message=safe_msg,
                    auth_required=False,
                    remedy=safe_remedy,
                    kind="upstream_timeout",
                )
                data: dict[str, Any] = {"auth_suspected": True, "remedy": remedy}
                if tail:
                    data["stderr_tail"] = tail
                raise UpstreamTimeoutError(-32001, msg, data=data)
        msg = f"Upstream MCP request '{method}' timed out after {timeout:.0f}s"
        self._record_error(code=-32001, message=msg, kind="upstream_timeout")
        raise UpstreamTimeoutError(-32001, msg, data={"stderr_tail": tail} if tail else None)

    async def _raise_stdout_closed_locked(self) -> None:
        # Give stderr drain a brief moment to capture the final diagnostic line before closing.
        await asyncio.sleep(0.02)
        tail = self._stderr_tail(5)
        stderr_joined = "\n".join(tail)
        if tail:
            logger.error(
                "Upstream MCP process closed stdout before responding; stderr tail: %s",
                " | ".join(tail),
            )
        await self._disconnect_locked()
        if self._is_workiq:
            auth_match = detect_workiq_auth_text(stderr_joined)
            if auth_match is not None:
                raise self._build_workiq_auth_error(auth_match)
        safe_msg = "Upstream MCP process closed stdout before responding"
        self._record_error(code=-32000, message=safe_msg, kind="upstream_disconnected")
        rpc_msg = f"{safe_msg} (stderr: {tail[-1]})" if tail else safe_msg
        raise UpstreamDisconnectedError(
            -32000, rpc_msg, data={"stderr_tail": tail} if tail else None
        )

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
                await self._raise_timeout_locked(method, timeout)
            try:
                line = await asyncio.wait_for(process.stdout.readline(), timeout=remaining)
            except TimeoutError:
                await self._raise_timeout_locked(method, timeout)
            except ValueError as exc:
                # StreamReader line limit exceeded.
                await self._disconnect_locked()
                raise UpstreamError(
                    -32603, "Upstream MCP response exceeded maximum line size"
                ) from exc

            if not line:
                await self._raise_stdout_closed_locked()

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
                if self._is_workiq:
                    auth_match = detect_workiq_auth_text(err_msg)
                    if auth_match is not None:
                        raise self._build_workiq_auth_error(auth_match)
                logger.warning("Upstream MCP returned JSON-RPC error %s: %s", code, err_msg[:400])
                self._record_error(
                    code=code,
                    message="Upstream MCP returned an error.",
                    kind="upstream_error",
                )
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

    def _filter_tools(
        self,
        tools: list[dict[str, Any]],
        allowed_tools: frozenset[str] | None,
    ) -> list[dict[str, Any]]:
        if allowed_tools is None:
            return tools
        return [
            tool
            for tool in tools
            if isinstance(tool, dict)
            and isinstance(tool.get("name"), str)
            and tool["name"] in allowed_tools
        ]

    def _check_tool_call_scope(
        self,
        req_id: Any,
        tool_name: str,
        allowed_tools: frozenset[str] | None,
        caller_name: str | None,
        resp_headers: dict[str, str],
    ) -> HttpRpcResult | None:
        if allowed_tools is None or tool_name in allowed_tools:
            return None
        logger.warning(
            "AUDIT denied tools/call: token=%r tool=%r reason=tool_not_in_scope",
            _log_token(caller_name or "unknown"),
            _log_token(tool_name),
        )
        return self._error_response(
            req_id,
            -32602,
            f"Permission denied: tool '{tool_name}' is not allowed for this token scope",
            data={"reason": "tool_not_allowed", "tool": tool_name},
            extra_headers=resp_headers,
        )

    def _upstream_error_response(
        self,
        req_id: Any,
        exc: UpstreamError,
        *,
        allowed_tools: frozenset[str] | None,
        resp_headers: dict[str, str],
    ) -> HttpRpcResult:
        if allowed_tools is None:
            return self._error_response(
                req_id, exc.code, exc.message, data=exc.data, extra_headers=resp_headers
            )

        message = exc.message
        data: Any = exc.data
        account = self.supervisor._workiq_account

        if isinstance(data, dict):
            clean_data = dict(data)
            clean_data.pop("stderr_tail", None)
            remedy_val = clean_data.get("remedy")
            if (
                clean_data.get("auth_required")
                or clean_data.get("auth_suspected")
                or (
                    isinstance(remedy_val, str)
                    and ("--account" in remedy_val or (account and account in remedy_val))
                )
            ):
                clean_data.pop("remedy", None)
            if isinstance(exc, UpstreamAuthRequiredError):
                clean_data.pop("detail", None)
            data = clean_data or None

        if isinstance(exc, UpstreamAuthRequiredError):
            message = "WorkIQ re-authentication required."
        elif isinstance(exc, UpstreamTimeoutError) and isinstance(exc.data, dict):
            remedy_raw = exc.data.get("remedy")
            if isinstance(remedy_raw, str) and remedy_raw and remedy_raw in message:
                message = message.replace(f" {remedy_raw}", "").replace(remedy_raw, "").strip()
        elif isinstance(exc, UpstreamDisconnectedError) and " (stderr: " in message:
            message = message.split(" (stderr: ", 1)[0]

        if account and account in message:
            message = message.replace(account, "<redacted>")

        return self._error_response(
            req_id, exc.code, message, data=data, extra_headers=resp_headers
        )

    async def handle_request(
        self,
        body: Any,
        headers: Mapping[str, str],
        *,
        allowed_tools: frozenset[str] | None = None,
        caller_name: str | None = None,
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
            return await self._handle_modern_method(
                req_id,
                method,
                params_dict,
                resp_headers,
                allowed_tools=allowed_tools,
                caller_name=caller_name,
            )

        # Legacy handshake mode (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05)
        legacy_headers: dict[str, str] = {}
        if header_version:
            legacy_headers["MCP-Protocol-Version"] = header_version
        incoming_session = self._get_header(headers, "Mcp-Session-Id")
        if incoming_session:
            legacy_headers["Mcp-Session-Id"] = incoming_session

        if not has_id:
            return HttpRpcResult(status=202, body=None, headers=legacy_headers)

        return await self._handle_legacy_method(
            req_id,
            method,
            params_dict,
            legacy_headers,
            allowed_tools=allowed_tools,
            caller_name=caller_name,
        )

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

    async def _execute_tool_call(
        self,
        req_id: Any,
        params: dict[str, Any],
        resp_headers: dict[str, str],
        *,
        allowed_tools: frozenset[str] | None,
        caller_name: str | None,
        modern: bool,
    ) -> HttpRpcResult:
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
        denied = self._check_tool_call_scope(
            req_id, tool_name, allowed_tools, caller_name, resp_headers
        )
        if denied is not None:
            return denied
        try:
            upstream_result = await self.supervisor.call_tool(tool_name, arguments or {})
        except UpstreamError as exc:
            return self._upstream_error_response(
                req_id, exc, allowed_tools=allowed_tools, resp_headers=resp_headers
            )
        if modern:
            result = dict(upstream_result)
            result["resultType"] = "complete"
            return self._result_response(req_id, result, extra_headers=resp_headers)
        clean_result = {
            key: value
            for key, value in upstream_result.items()
            if key not in _MODERN_ONLY_RESULT_KEYS
        }
        return self._result_response(req_id, clean_result, extra_headers=resp_headers)

    async def _handle_modern_method(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
        resp_headers: dict[str, str],
        *,
        allowed_tools: frozenset[str] | None = None,
        caller_name: str | None = None,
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
                return self._upstream_error_response(
                    req_id, exc, allowed_tools=allowed_tools, resp_headers=resp_headers
                )
            scoped_tools = self._filter_tools(tools, allowed_tools)
            return self._result_response(
                req_id,
                {
                    "tools": scoped_tools,
                    "resultType": "complete",
                    "ttlMs": self.ttl_ms,
                    "cacheScope": self.cache_scope,
                },
                extra_headers=resp_headers,
            )

        if method == "tools/call":
            return await self._execute_tool_call(
                req_id,
                params,
                resp_headers,
                allowed_tools=allowed_tools,
                caller_name=caller_name,
                modern=True,
            )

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
        *,
        allowed_tools: frozenset[str] | None = None,
        caller_name: str | None = None,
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
                return self._upstream_error_response(
                    req_id, exc, allowed_tools=allowed_tools, resp_headers=resp_headers
                )
            scoped_tools = self._filter_tools(tools, allowed_tools)
            return self._result_response(req_id, {"tools": scoped_tools}, extra_headers=resp_headers)

        if method == "tools/call":
            return await self._execute_tool_call(
                req_id,
                params,
                resp_headers,
                allowed_tools=allowed_tools,
                caller_name=caller_name,
                modern=False,
            )

        return self._error_response(
            req_id,
            -32601,
            f"Method not found: {method}",
            extra_headers=resp_headers,
        )
