"""Regression tests for P0/P1/P2 review findings (safety, recovery, env hygiene, logs)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import textwrap
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

from tests.test_scoped_tokens_and_recovery import (
    CUSTOM_TOKEN,
    FULL_TOKEN,
    READONLY_TOKEN,
    SCHEMA_DROP_UPSTREAM_SCRIPT,
    _bearer,
)
from workiq_mcp_bridge.bridge import (
    AUTH_REQUIRED_CODE,
    PROTOCOL_2026,
    SCHEMA_DROP_EMPTY_TOOLS_REASON,
    SCHEMA_DROP_UNKNOWN_TOOL_REASON,
    StdioMcpSupervisor,
    is_unknown_tool_error,
)
from workiq_mcp_bridge.server import (
    READ_ONLY_TOOLS_PRESET,
    TOKENS_ENV_VAR,
    TOKENS_FILE_ENV_VAR,
    TokenSpec,
    create_app,
    load_tokens_config,
    resolve_allow_tools,
)

ENV_INSPECT_UPSTREAM_SCRIPT = textwrap.dedent(
    """
    import json
    import os
    import sys

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        req_id = msg.get("id")
        method = msg.get("method")
        if req_id is None:
            continue
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "env-inspector", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {"name": "fetch", "inputSchema": {"type": "object"}},
                    ]
                },
            }
        elif method == "tools/call":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps(dict(os.environ))}
                    ],
                    "isError": False,
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": "unknown"},
            }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    """
).strip()

SCOPED_ERRORS_UPSTREAM_SCRIPT = textwrap.dedent(
    """
    import json
    import sys
    import time

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if req_id is None:
            continue
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "WorkIQ", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [{"name": "fetch", "inputSchema": {"type": "object"}}]
                },
            }
        elif method == "tools/call":
            mode = (params.get("arguments") or {}).get("mode")
            if mode == "auth_401":
                sys.stderr.write("INTERNAL_STDERR_SECRET_LINE\\n")
                sys.stderr.flush()
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "structuredContent": {
                            "results": [
                                {
                                    "statusCode": 401,
                                    "error": {"code": "InvalidAuthenticationToken"},
                                }
                            ]
                        },
                        "isError": False,
                    },
                }
            elif mode == "stderr_crash":
                sys.stderr.write("SENSITIVE_CRASH_DIAGNOSTIC_LINE\\n")
                sys.stderr.flush()
                sys.exit(1)
            elif mode == "auth_crash":
                sys.stderr.write(
                    "AADSTS50076 token cache /Users/alice/.workiq/cache.bin "
                    "--account private-acct@contoso.com CRASH_AUTH_SECRET\\n"
                )
                sys.stderr.flush()
                sys.exit(1)
            elif mode == "timeout":
                sys.stderr.write("WAITING_ON_PRIVATE_PROFILE\\n")
                sys.stderr.flush()
                time.sleep(5)
                continue
            elif mode == "auth_timeout":
                sys.stderr.write(
                    "Error 530084 waiting on /Users/alice/private/sso.db "
                    "--account private-acct@contoso.com TIMEOUT_AUTH_SECRET\\n"
                )
                sys.stderr.flush()
                time.sleep(5)
                continue
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
                }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": "unknown"},
            }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    """
).strip()


# ---------------------------------------------------------------------------
# P0-1: Never replay mutating tools; verify schema drop via tools/list probe
# ---------------------------------------------------------------------------


def test_is_unknown_tool_error_requires_matching_tool_name() -> None:
    assert is_unknown_tool_error(-32602, "Unknown tool: 'fetch'", tool_name="fetch") is True
    assert is_unknown_tool_error(-32602, "Unknown tool: 'fetch_blob'", tool_name="fetch") is False
    assert is_unknown_tool_error(-32602, "Unknown tool: 'other'", tool_name="fetch") is False


async def test_mutating_tool_never_replayed_on_schema_drop(tmp_path: Path) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        restart_backoff_base=0.05,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # Simulate spawn #1 dropping create_entity from its tool schema.
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_unknown_create_on_spawn"] = 1
        state_file.write_text(json.dumps(state), encoding="utf-8")

        resp = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "create_entity", "arguments": {"title": "once"}},
                },
                headers=headers,
            )
        ).json()

        # Original error returned, upstream restarted to heal, and mutating tool called ONCE.
        assert resp["error"]["code"] == -32602
        final_state = json.loads(state_file.read_text(encoding="utf-8"))
        assert final_state["call:create_entity"] == 1
        assert final_state["spawns"] == 2
        assert supervisor.upstream_restarts == 1
        assert supervisor.last_restart_reason == SCHEMA_DROP_UNKNOWN_TOOL_REASON


async def test_argument_echoed_unknown_tool_never_restarts_when_still_listed(
    tmp_path: Path,
) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. Argument-echoed error mentions 'fetch', but live tools/list probe still lists fetch.
        r_echo = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"echo_unknown_tool": True}},
                },
                headers=headers,
            )
        ).json()
        assert r_echo["error"]["code"] == -32602

        # 2. Error mentions a different tool name than the requested tool.
        r_wrong = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"wrong_tool_name_error": True}},
                },
                headers=headers,
            )
        ).json()
        assert r_wrong["error"]["code"] == -32602

        state = json.loads(state_file.read_text(encoding="utf-8"))
        assert state["spawns"] == 1
        assert state["call:fetch"] == 2
        assert supervisor.upstream_restarts == 0


# ---------------------------------------------------------------------------
# P0-2 & P1: Mixed traffic circuit breaker, removed tools, handshake cooldown, TTL
# ---------------------------------------------------------------------------


async def test_interleaved_mixed_traffic_stays_bounded_by_circuit_breaker(
    tmp_path: Path,
) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        restart_backoff_base=0.12,
        restart_backoff_max=5.0,
        restart_max_consecutive=2,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_fetch_after_handshake"] = True
        state_file.write_text(json.dumps(state), encoding="utf-8")

        async def call_tool(req_id: int, name: str) -> dict:
            resp = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": {}},
                },
                headers=headers,
            )
            return await resp.json()

        # First failing fetch triggers restart #1; retry fails too.
        assert (await call_tool(1, "fetch"))["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 1

        # Interleaved succeeding discover MUST NOT clear fetch's backoff or failure count.
        assert (await call_tool(2, "discover"))["result"]["isError"] is False
        assert (await call_tool(3, "fetch"))["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 1

        # After backoff elapses, another succeeding discover still does NOT reset consecutive count.
        await asyncio.sleep(0.15)
        assert (await call_tool(4, "discover"))["result"]["isError"] is False

        # Second failing fetch triggers restart #2 and trips the circuit breaker.
        assert (await call_tool(5, "fetch"))["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 2
        assert supervisor.restart_circuit_open is True

        # Repeated interleaved discover + fetch calls remain strictly bounded by open circuit.
        for idx in range(6, 12):
            assert (await call_tool(idx * 2, "discover"))["result"]["isError"] is False
            assert (await call_tool(idx * 2 + 1, "fetch"))["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 2
        assert supervisor.restart_circuit_open is True


async def test_intentionally_removed_tool_does_not_restart_infinitely(tmp_path: Path) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        restart_backoff_base=0.02,
        restart_backoff_max=0.05,
        restart_max_consecutive=5,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["permanently_remove_fetch"] = True
        state_file.write_text(json.dumps(state), encoding="utf-8")

        # First call restarts once; fresh non-empty tools/list omits 'fetch' -> discarded.
        r1 = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {}},
                },
                headers=headers,
            )
        ).json()
        assert r1["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 1

        # Even after backoff elapses, 'fetch' was dropped from _known_tool_names (no core fallback).
        await asyncio.sleep(0.06)
        r2 = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {}},
                },
                headers=headers,
            )
        ).json()
        assert r2["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 1


async def test_partial_schema_loss_during_ttl_refresh_still_triggers_recovery(
    tmp_path: Path,
) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        tools_cache_ttl=0.05,
        restart_backoff_base=0.05,
        restart_backoff_max=1.0,
        restart_max_consecutive=3,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # Spawn #1 partially drops 'fetch' (while still advertising 'discover' & 'create_entity').
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_unknown_fetch_on_spawn"] = 1
        state_file.write_text(json.dumps(state), encoding="utf-8")

        # Ordinary TTL tools/list refresh observes the partial list without 'fetch',
        # but must preserve the prior _known_tool_names baseline.
        await asyncio.sleep(0.07)
        listed = await (
            await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                headers=headers,
            )
        ).json()
        assert [t["name"] for t in listed["result"]["tools"]] == ["discover", "create_entity"]
        assert supervisor.upstream_restarts == 0

        # Subsequent tools/call('fetch') gets Unknown tool: 'fetch' and still triggers
        # single-flight recovery because 'fetch' was preserved in _known_tool_names.
        recovered = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {}},
                },
                headers=headers,
            )
        ).json()
        assert "result" in recovered
        payload = json.loads(recovered["result"]["content"][0]["text"])
        assert payload["tool"] == "fetch"
        assert payload["spawn_index"] == 2
        assert supervisor.upstream_restarts == 1
        assert supervisor.last_restart_reason == SCHEMA_DROP_UNKNOWN_TOOL_REASON


async def test_failed_recovery_handshake_enforces_cooldown_across_concurrent_callers(
    tmp_path: Path,
) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        restart_backoff_base=0.2,
        restart_backoff_max=5.0,
        restart_max_consecutive=2,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # Spawn #1 drops fetch; recovery spawn #2 and #3 crash during initialize handshake.
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_unknown_fetch_on_spawn"] = 1
        state["fail_handshake_on_spawns"] = [2, 3]
        state_file.write_text(json.dumps(state), encoding="utf-8")

        async def do_fetch(req_id: int) -> dict:
            resp = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {}},
                },
                headers=headers,
            )
            return await resp.json()

        # Fire 5 concurrent callers: only ONE recovery spawn (#2) should occur;
        # the remaining 4 callers must hit recovery cooldown without respawning.
        results = await asyncio.gather(*(do_fetch(i) for i in range(1, 6)))
        for body in results:
            assert "error" in body
            assert body["error"]["code"] == -32000

        mid_state = json.loads(state_file.read_text(encoding="utf-8"))
        assert mid_state["spawns"] == 2
        assert supervisor.upstream_restarts == 1

        # After cooldown elapses, next attempt tries spawn #3 (fails -> trips circuit breaker).
        await asyncio.sleep(0.25)
        r_after = await do_fetch(10)
        assert r_after["error"]["code"] == -32000
        assert supervisor.restart_circuit_open is True
        end_state = json.loads(state_file.read_text(encoding="utf-8"))
        assert end_state["spawns"] == 3


async def test_http_tools_list_ttl_expiry_recovers_and_errors_when_unrecovered(
    tmp_path: Path,
) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        tools_cache_ttl=0.05,
        restart_backoff_base=0.1,
        restart_backoff_max=5.0,
        restart_max_consecutive=2,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. Spawn #1 drops tools/list to []; after TTL expires, ordinary HTTP tools/list recovers.
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_empty_on_spawn"] = 1
        state_file.write_text(json.dumps(state), encoding="utf-8")

        await asyncio.sleep(0.07)
        recovered = await (
            await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                headers=headers,
            )
        ).json()
        assert [t["name"] for t in recovered["result"]["tools"]] == [
            "fetch",
            "discover",
            "create_entity",
        ]
        assert supervisor.upstream_restarts == 1
        assert supervisor.last_restart_reason == SCHEMA_DROP_EMPTY_TOOLS_REASON

        # 2. Persistent empty schema drop raises JSON-RPC -32000 instead of returning cacheable [].
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["always_empty_tools"] = True
        state_file.write_text(json.dumps(state), encoding="utf-8")

        await asyncio.sleep(0.07)
        failed = await (
            await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers=headers,
            )
        ).json()
        assert "result" not in failed
        assert failed["error"]["code"] == -32000
        assert "empty" in failed["error"]["message"].lower()


# ---------------------------------------------------------------------------
# P1-3 & P1-4: Child env secret stripping + log-injection prevention
# ---------------------------------------------------------------------------


async def test_child_process_env_strips_bridge_token_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = tmp_path / "env_upstream.py"
    script.write_text(ENV_INSPECT_UPSTREAM_SCRIPT, encoding="utf-8")

    monkeypatch.setenv(TOKENS_ENV_VAR, '[{"name":"e","token":"secret-env-blob","preset":"full"}]')
    monkeypatch.setenv(TOKENS_FILE_ENV_VAR, "/tmp/tokens.toml")
    monkeypatch.setenv("WORKIQ_CUSTOM_CALLER_TOKEN", CUSTOM_TOKEN)
    monkeypatch.setenv("WORKIQ_BENIGN_VAR", "keep-me")

    tokens_toml = tmp_path / "tokens.toml"
    tokens_toml.write_text(
        textwrap.dedent(
            """
            [tokens.custom]
            token_env = "WORKIQ_CUSTOM_CALLER_TOKEN"
            preset = "read-only"
            """
        ).strip(),
        encoding="utf-8",
    )
    loaded = load_tokens_config(tokens_toml)

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script),),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    app = create_app(supervisor, tokens=loaded, warm_start=True)

    async with TestClient(TestServer(app)) as client:
        resp = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {}},
                },
                headers=_bearer(CUSTOM_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026}),
            )
        ).json()
        child_env = json.loads(resp["result"]["content"][0]["text"])
        assert TOKENS_ENV_VAR not in child_env
        assert TOKENS_FILE_ENV_VAR not in child_env
        assert "WORKIQ_CUSTOM_CALLER_TOKEN" not in child_env
        assert child_env.get("WORKIQ_BENIGN_VAR") == "keep-me"


async def test_audit_and_request_logs_escape_newlines_and_bound_length(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    script = tmp_path / "workiq.js"
    state_file = tmp_path / "state.json"
    script.write_text(SCHEMA_DROP_UPSTREAM_SCRIPT, encoding="utf-8")
    state_file.write_text(json.dumps({}), encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    app = create_app(
        supervisor,
        tokens=[TokenSpec(name="ro", token=READONLY_TOKEN, allow_tools=READ_ONLY_TOOLS_PRESET)],
        warm_start=True,
    )
    headers = _bearer(READONLY_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})
    caplog.set_level(logging.INFO, logger="workiq_mcp_bridge")

    evil_tool = "delete_entity\r\nFAKE_AUDIT_LINE " + ("x" * 200)
    evil_method = "bogus/method\nFAKE_POST_LINE " + ("y" * 200)

    async with TestClient(TestServer(app)) as client:
        await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": evil_tool, "arguments": {}},
            },
            headers=headers,
        )
        await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": evil_method, "params": {}},
            headers=headers,
        )

    audit_recs = [r.getMessage() for r in caplog.records if "AUDIT denied tools/call" in r.getMessage()]
    post_recs = [r.getMessage() for r in caplog.records if "POST /mcp caller=" in r.getMessage()]
    assert len(audit_recs) == 1
    assert "\n" not in audit_recs[0]
    assert "\r" not in audit_recs[0]
    assert "\\r\\nFAKE_AUDIT_LINE" in audit_recs[0]
    assert "x" * 130 not in audit_recs[0]

    evil_post = [m for m in post_recs if "bogus/method" in m]
    assert len(evil_post) == 1
    assert "\n" not in evil_post[0]
    assert "\\nFAKE_POST_LINE" in evil_post[0]
    assert "y" * 130 not in evil_post[0]


# ---------------------------------------------------------------------------
# P2: Preset expansion, scoped error sanitization, POSIX config permissions
# ---------------------------------------------------------------------------


def test_allow_tools_expands_presets_and_rejects_mixed_unrestricted_keywords() -> None:
    assert resolve_allow_tools(allow_tools="read-only,call_function") == (
        READ_ONLY_TOOLS_PRESET | {"call_function"}
    )
    assert resolve_allow_tools(allow_tools=["read_only", "call_function"]) == (
        READ_ONLY_TOOLS_PRESET | {"call_function"}
    )
    with pytest.raises(ValueError, match="mix 'all'"):
        resolve_allow_tools(allow_tools="all,fetch")
    with pytest.raises(ValueError, match="mix 'full'"):
        resolve_allow_tools(allow_tools=["full", "fetch"])


async def test_scoped_caller_omits_stderr_tail_and_account_remedy_details(
    tmp_path: Path,
) -> None:
    script = tmp_path / "workiq.js"
    script.write_text(SCOPED_ERRORS_UPSTREAM_SCRIPT, encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), "--account", "private-acct@contoso.com"),
        request_timeout=0.4,
        startup_timeout=5.0,
    )
    app = create_app(
        supervisor,
        auth_token=FULL_TOKEN,
        tokens=[
            TokenSpec(name="ro", token=READONLY_TOKEN, allow_tools=READ_ONLY_TOOLS_PRESET),
        ],
        warm_start=True,
    )
    full_headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})
    ro_headers = _bearer(READONLY_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. Auth 401: unscoped gets remedy + stderr_tail; scoped omits both and account email.
        r_full = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "auth_401"}},
                },
                headers=full_headers,
            )
        ).json()
        assert r_full["error"]["code"] == AUTH_REQUIRED_CODE
        assert "private-acct@contoso.com" in r_full["error"]["data"]["remedy"]
        assert "stderr_tail" in r_full["error"]["data"]

        r_scoped = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "auth_401"}},
                },
                headers=ro_headers,
            )
        ).json()
        assert r_scoped["error"]["code"] == AUTH_REQUIRED_CODE
        assert r_scoped["error"]["message"] == "WorkIQ re-authentication required."
        assert r_scoped["error"]["data"] == {"auth_required": True}
        assert "detail" not in r_scoped["error"]["data"]
        assert "stderr_tail" not in r_scoped["error"]["data"]
        assert "remedy" not in r_scoped["error"]["data"]
        assert "private-acct@contoso.com" not in json.dumps(r_scoped)
        assert "INTERNAL_STDERR_SECRET_LINE" not in json.dumps(r_scoped)

        # 2. Stderr crash: scoped omits stderr_tail and stderr suffix in message.
        r_crash = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "stderr_crash"}},
                },
                headers=ro_headers,
            )
        ).json()
        assert r_crash["error"]["code"] == -32000
        assert "SENSITIVE_CRASH_DIAGNOSTIC_LINE" not in json.dumps(r_crash)
        assert "stderr_tail" not in (r_crash["error"].get("data") or {})

        # 3. WorkIQ timeout: scoped omits stderr_tail and account-bearing remedy.
        r_timeout = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "timeout"}},
                },
                headers=ro_headers,
            )
        ).json()
        assert r_timeout["error"]["code"] == -32001
        assert "private-acct@contoso.com" not in json.dumps(r_timeout)
        assert "WAITING_ON_PRIVATE_PROFILE" not in json.dumps(r_timeout)
        assert "remedy" not in (r_timeout["error"].get("data") or {})
        assert "stderr_tail" not in (r_timeout["error"].get("data") or {})

        # 4. Auth crash (AADSTS + local path + --account): scoped gets fixed message & no detail.
        r_auth_crash_scoped = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "auth_crash"}},
                },
                headers=ro_headers,
            )
        ).json()
        assert r_auth_crash_scoped["error"]["code"] == AUTH_REQUIRED_CODE
        assert r_auth_crash_scoped["error"]["message"] == "WorkIQ re-authentication required."
        assert r_auth_crash_scoped["error"]["data"] == {"auth_required": True}
        crash_blob = json.dumps(r_auth_crash_scoped)
        for forbidden in (
            "AADSTS50076",
            "/Users/alice",
            "private-acct@contoso.com",
            "--account",
            "CRASH_AUTH_SECRET",
        ):
            assert forbidden not in crash_blob

        # 5. Auth timeout (530084 + local path + --account): scoped gets fixed message & no detail.
        r_auth_timeout_scoped = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "auth_timeout"}},
                },
                headers=ro_headers,
            )
        ).json()
        assert r_auth_timeout_scoped["error"]["code"] == AUTH_REQUIRED_CODE
        assert r_auth_timeout_scoped["error"]["message"] == "WorkIQ re-authentication required."
        assert r_auth_timeout_scoped["error"]["data"] == {"auth_required": True}
        timeout_blob = json.dumps(r_auth_timeout_scoped)
        for forbidden in (
            "530084",
            "/Users/alice",
            "private-acct@contoso.com",
            "--account",
            "TIMEOUT_AUTH_SECRET",
        ):
            assert forbidden not in timeout_blob

        # Unscoped caller still receives full diagnostic detail/remedy/stderr_tail on auth crash.
        r_auth_crash_full = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": "auth_crash"}},
                },
                headers=full_headers,
            )
        ).json()
        assert r_auth_crash_full["error"]["code"] == AUTH_REQUIRED_CODE
        assert "AADSTS50076" in r_auth_crash_full["error"]["data"]["detail"]
        assert "private-acct@contoso.com" in r_auth_crash_full["error"]["data"]["remedy"]
        assert "stderr_tail" in r_auth_crash_full["error"]["data"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode enforcement")
def test_tokens_file_with_inline_secrets_refuses_group_or_world_readable(
    tmp_path: Path,
) -> None:
    inline_toml = tmp_path / "inline.toml"
    inline_toml.write_text(
        textwrap.dedent(
            f"""
            [tokens.admin]
            token = "{FULL_TOKEN}"
            allow_tools = "*"
            """
        ).strip(),
        encoding="utf-8",
    )
    os.chmod(inline_toml, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        load_tokens_config(inline_toml)

    os.chmod(inline_toml, 0o600)
    assert len(load_tokens_config(inline_toml)) == 1

    # Config referencing token_file (no inline secrets) is permitted at 0644.
    secret_file = tmp_path / "secret.token"
    secret_file.write_text(READONLY_TOKEN + "\n", encoding="utf-8")
    os.chmod(secret_file, 0o600)
    ref_toml = tmp_path / "refs.toml"
    ref_toml.write_text(
        textwrap.dedent(
            """
            [tokens.reader]
            token_file = "secret.token"
            preset = "read-only"
            """
        ).strip(),
        encoding="utf-8",
    )
    os.chmod(ref_toml, 0o644)
    assert len(load_tokens_config(ref_toml)) == 1
