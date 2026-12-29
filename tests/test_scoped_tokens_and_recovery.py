"""Tests for tool-scoped bearer tokens, non-loopback auth safety, and schema-drop recovery."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import textwrap
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner

from workiq_mcp_bridge.bridge import (
    PROTOCOL_2026,
    SCHEMA_DROP_EMPTY_TOOLS_REASON,
    SCHEMA_DROP_UNKNOWN_TOOL_REASON,
    StdioMcpSupervisor,
    is_unknown_tool_error,
)
from workiq_mcp_bridge.cli import main as cli_main
from workiq_mcp_bridge.server import (
    READ_ONLY_TOOLS_PRESET,
    TOKENS_ENV_VAR,
    TokenSpec,
    create_app,
    format_token_scopes_summary,
    load_tokens_config,
    load_tokens_from_env,
    parse_tokens_config,
    resolve_allow_tools,
    run_server,
    validate_bind_and_auth,
)

FULL_TOKEN = "full-" + "a" * 56
READONLY_TOKEN = "ro-" + "b" * 58
CUSTOM_TOKEN = "custom-" + "c" * 54


SCOPED_UPSTREAM_SCRIPT = textwrap.dedent(
    """
    import json
    import os
    import sys
    from pathlib import Path

    counter_file = Path(sys.argv[1])

    def bump(name: str) -> int:
        data = {}
        if counter_file.exists():
            data = json.loads(counter_file.read_text(encoding="utf-8"))
        data[name] = data.get(name, 0) + 1
        counter_file.write_text(json.dumps(data), encoding="utf-8")
        return data[name]

    TOOLS = [
        {"name": "fetch", "description": "Read Graph", "inputSchema": {"type": "object"}},
        {"name": "retrieve", "description": "Retrieve item", "inputSchema": {"type": "object"}},
        {"name": "discover", "description": "Discover paths", "inputSchema": {"type": "object"}},
        {"name": "create_entity", "description": "Create item", "inputSchema": {"type": "object"}},
        {"name": "delete_entity", "description": "Delete item", "inputSchema": {"type": "object"}},
    ]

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
            bump("initialize")
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "fake-workiq", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            bump("tools/list")
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            tool_name = params.get("name")
            count = bump(f"call:{tool_name}")
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"tool": tool_name, "pid": os.getpid(), "count": count}
                            ),
                        }
                    ],
                    "isError": False,
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown method: {method}"},
            }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    """
).strip()


SCHEMA_DROP_UPSTREAM_SCRIPT = textwrap.dedent(
    """
    import json
    import os
    import sys
    from pathlib import Path

    state_file = Path(sys.argv[1])

    def read_state() -> dict:
        if state_file.exists():
            return json.loads(state_file.read_text(encoding="utf-8"))
        return {}

    def write_state(data: dict) -> None:
        state_file.write_text(json.dumps(data), encoding="utf-8")

    def bump(key: str) -> int:
        data = read_state()
        data[key] = data.get(key, 0) + 1
        write_state(data)
        return data[key]

    TOOLS = [
        {"name": "fetch", "description": "Read Graph", "inputSchema": {"type": "object"}},
        {"name": "discover", "description": "Discover paths", "inputSchema": {"type": "object"}},
        {"name": "create_entity", "description": "Create item", "inputSchema": {"type": "object"}},
    ]

    spawn_index = bump("spawns")
    tools_list_calls_this_spawn = 0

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
        state = read_state()

        if method == "initialize":
            bump("initialize")
            if spawn_index in (state.get("fail_handshake_on_spawns") or []):
                sys.stderr.write("simulated handshake crash\\n")
                sys.stderr.flush()
                os._exit(1)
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
            bump("tools/list")
            tools_list_calls_this_spawn += 1
            drop_empty_on_spawn = state.get("drop_empty_on_spawn")
            if (
                state.get("always_empty_tools")
                or state.get("always_unknown_fetch")
                or (drop_empty_on_spawn is not None and spawn_index == drop_empty_on_spawn)
            ):
                tools_out = []
            elif state.get("permanently_remove_fetch") and (
                spawn_index >= 2 or tools_list_calls_this_spawn > 1
            ):
                tools_out = [t for t in TOOLS if t["name"] != "fetch"]
            elif state.get("drop_fetch_after_handshake") and tools_list_calls_this_spawn > 1:
                tools_out = [t for t in TOOLS if t["name"] != "fetch"]
            elif state.get("drop_unknown_fetch_on_spawn") == spawn_index:
                tools_out = [t for t in TOOLS if t["name"] != "fetch"]
            elif state.get("drop_unknown_create_on_spawn") == spawn_index:
                tools_out = [t for t in TOOLS if t["name"] != "create_entity"]
            else:
                tools_out = TOOLS
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_out}}
        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            bump(f"call:{tool_name}")

            if tool_name == "totally_nonexistent_tool":
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Unknown tool: 'totally_nonexistent_tool'"},
                }
            elif arguments.get("invalid_params"):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: missing required field 'url'"},
                }
            elif arguments.get("echo_unknown_tool"):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": f"Invalid argument containing unknown tool '{tool_name}'",
                    },
                }
            elif arguments.get("wrong_tool_name_error"):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": "Unknown tool: 'some_other_tool'",
                    },
                }
            elif (
                (
                    state.get("always_unknown_fetch")
                    or state.get("drop_fetch_after_handshake")
                    or state.get("permanently_remove_fetch")
                )
                and tool_name == "fetch"
            ):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Unknown tool: 'fetch'"},
                }
            elif (
                state.get("drop_unknown_fetch_on_spawn") == spawn_index
                and tool_name == "fetch"
            ):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Unknown tool: 'fetch'"},
                }
            elif (
                state.get("drop_unknown_create_on_spawn") == spawn_index
                and tool_name == "create_entity"
            ):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Unknown tool: 'create_entity'"},
                }
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {
                                        "tool": tool_name,
                                        "pid": os.getpid(),
                                        "spawn_index": spawn_index,
                                    }
                                ),
                            }
                        ],
                        "isError": False,
                    },
                }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown method: {method}"},
            }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    """
).strip()


def _bearer(token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


# ---------------------------------------------------------------------------
# 1. Tool-scoped bearer tokens (backwards compatibility + scoping enforcement)
# ---------------------------------------------------------------------------


async def test_backwards_compatible_single_token_allows_all_tools(tmp_path: Path) -> None:
    script = tmp_path / "upstream.py"
    counters = tmp_path / "counters.json"
    script.write_text(SCOPED_UPSTREAM_SCRIPT, encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(counters)),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)

    async with TestClient(TestServer(app)) as client:
        # /health preserves baseline shape without scoped_tokens_count.
        health = await (await client.get("/health")).json()
        assert "scoped_tokens_count" not in health
        assert health["tools_count"] == 5

        list_resp = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers=_bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026}),
        )
        names = [t["name"] for t in (await list_resp.json())["result"]["tools"]]
        assert names == ["fetch", "retrieve", "discover", "create_entity", "delete_entity"]

        call_resp = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "create_entity", "arguments": {}},
            },
            headers=_bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026}),
        )
        assert (await call_resp.json())["result"]["isError"] is False


async def test_scoped_readonly_token_filters_list_and_blocks_writes(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    script = tmp_path / "upstream.py"
    counters = tmp_path / "counters.json"
    script.write_text(SCOPED_UPSTREAM_SCRIPT, encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(counters)),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    app = create_app(
        supervisor,
        auth_token=FULL_TOKEN,
        tokens=[
            TokenSpec(
                name="teams-reader",
                token=READONLY_TOKEN,
                allow_tools=READ_ONLY_TOOLS_PRESET,
            ),
            TokenSpec(
                name="fetch-only",
                token=CUSTOM_TOKEN,
                allow_tools=frozenset({"fetch"}),
            ),
        ],
        warm_start=True,
    )

    caplog.set_level(logging.INFO, logger="workiq_mcp_bridge")

    async with TestClient(TestServer(app)) as client:
        # /health reports count of scoped tokens without leaking secrets or names.
        health = await (await client.get("/health")).json()
        health_text = json.dumps(health)
        assert health["scoped_tokens_count"] == 2
        assert FULL_TOKEN not in health_text
        assert READONLY_TOKEN not in health_text
        assert CUSTOM_TOKEN not in health_text
        assert "teams-reader" not in health_text

        # Modern 2026-07-28: read-only token sees only allowed tools.
        ro_modern = _bearer(READONLY_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})
        ro_list = await (
            await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                headers=ro_modern,
            )
        ).json()
        assert [t["name"] for t in ro_list["result"]["tools"]] == [
            "fetch",
            "retrieve",
            "discover",
        ]

        # Legacy 2025-06-18: fetch-only token sees only 'fetch'.
        custom_legacy = _bearer(CUSTOM_TOKEN, {"MCP-Protocol-Version": "2025-06-18"})
        custom_list = await (
            await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers=custom_legacy,
            )
        ).json()
        assert [t["name"] for t in custom_list["result"]["tools"]] == ["fetch"]

        # Full token still sees all 5 tools (supervisor cache untouched).
        full_list = await (
            await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                headers=_bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026}),
            )
        ).json()
        assert [t["name"] for t in full_list["result"]["tools"]] == [
            "fetch",
            "retrieve",
            "discover",
            "create_entity",
            "delete_entity",
        ]

        # Read-only token can call 'fetch'.
        ro_fetch = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"url": "/me"}},
                },
                headers=ro_modern,
            )
        ).json()
        assert ro_fetch["result"]["isError"] is False

        # Read-only token is DENIED on 'create_entity' (modern) without hitting upstream.
        ro_write = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "create_entity", "arguments": {}},
                },
                headers=ro_modern,
            )
        ).json()
        assert ro_write["error"]["code"] == -32602
        assert "Permission denied" in ro_write["error"]["message"]
        assert ro_write["error"]["data"] == {
            "reason": "tool_not_allowed",
            "tool": "create_entity",
        }

        # Fetch-only token is DENIED on 'retrieve' (legacy) without hitting upstream.
        custom_denied = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "retrieve", "arguments": {}},
                },
                headers=custom_legacy,
            )
        ).json()
        assert custom_denied["error"]["code"] == -32602
        assert custom_denied["error"]["data"]["tool"] == "retrieve"

        # Upstream NEVER received denied tool calls.
        counts = json.loads(counters.read_text(encoding="utf-8"))
        assert counts.get("call:fetch") == 1
        assert counts.get("call:create_entity", 0) == 0
        assert counts.get("call:retrieve", 0) == 0

        # Audit log recorded denials without ever leaking bearer secrets.
        all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        assert "AUDIT denied tools/call: token='teams-reader' tool='create_entity'" in all_logs
        assert "AUDIT denied tools/call: token='fetch-only' tool='retrieve'" in all_logs
        assert FULL_TOKEN not in all_logs
        assert READONLY_TOKEN not in all_logs
        assert CUSTOM_TOKEN not in all_logs


def test_tokens_config_loading_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_file = tmp_path / "reader.token"
    secret_file.write_text(READONLY_TOKEN + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(secret_file, 0o600)
    monkeypatch.setenv("WORKIQ_TEST_CUSTOM_TOKEN", CUSTOM_TOKEN)

    toml_path = tmp_path / "tokens.toml"
    toml_path.write_text(
        textwrap.dedent(
            f"""
            [tokens.admin]
            token = "{FULL_TOKEN}"
            allow_tools = "*"

            [tokens.reader]
            token_file = "reader.token"
            preset = "read-only"

            [tokens.extended]
            token_env = "WORKIQ_TEST_CUSTOM_TOKEN"
            preset = "read-only"
            allow_tools = ["call_function"]
            """
        ).strip(),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(toml_path, 0o600)

    loaded = load_tokens_config(toml_path)
    by_name = {spec.name: spec for spec in loaded}
    assert by_name["admin"].allow_tools is None
    assert by_name["reader"].allow_tools == READ_ONLY_TOOLS_PRESET
    assert by_name["extended"].allow_tools == READ_ONLY_TOOLS_PRESET | {"call_function"}
    assert by_name["extended"].source_env == "WORKIQ_TEST_CUSTOM_TOKEN"

    # TokenSpec repr and scope summary never leak secrets.
    summary = format_token_scopes_summary(loaded)
    for spec in loaded:
        assert spec.token not in repr(spec)
        assert spec.token not in summary
    assert "admin=all" in summary
    assert "reader=read-only(7 tools)" in summary

    # JSON file + env var parsing.
    json_path = tmp_path / "tokens.json"
    json_payload = {
        "tokens": [
            {"name": "ro", "token": READONLY_TOKEN, "preset": "read-only"},
            {"name": "custom", "token": CUSTOM_TOKEN, "allow_tools": ["fetch", "discover"]},
        ]
    }
    json_path.write_text(json.dumps(json_payload), encoding="utf-8")
    if os.name == "posix":
        os.chmod(json_path, 0o600)
    json_loaded = load_tokens_config(json_path)
    assert len(json_loaded) == 2
    assert json_loaded[1].allow_tools == frozenset({"fetch", "discover"})

    monkeypatch.setenv(TOKENS_ENV_VAR, json.dumps(json_payload))
    env_loaded = load_tokens_from_env()
    assert len(env_loaded) == 2

    # Fail-closed validation cases.
    with pytest.raises(ValueError, match="allow_tools"):
        parse_tokens_config({"tokens": {"bad": {"token": FULL_TOKEN}}})
    with pytest.raises(ValueError, match="Unknown token preset"):
        resolve_allow_tools(preset="super-admin")
    with pytest.raises(ValueError, match="Ambiguous"):
        resolve_allow_tools(preset="full", allow_tools=["fetch"])
    with pytest.raises(ValueError, match="mix '\\*'"):
        resolve_allow_tools(allow_tools=["*", "fetch"])
    with pytest.raises(ValueError, match="Duplicate bearer token secret"):
        parse_tokens_config(
            {
                "tokens": [
                    {"name": "a", "token": FULL_TOKEN, "allow_tools": "*"},
                    {"name": "b", "token": FULL_TOKEN, "preset": "read-only"},
                ]
            }
        )


# ---------------------------------------------------------------------------
# 2. Non-loopback authentication safety
# ---------------------------------------------------------------------------


def test_non_loopback_refuses_unauthenticated_startup_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        web,
        "run_app",
        lambda *_a, **_kw: pytest.fail("web.run_app must never be called without auth"),
    )

    # Library-level guard refuses empty tokens on non-loopback.
    with pytest.raises(ValueError, match="unauthenticated non-loopback"):
        validate_bind_and_auth("0.0.0.0", allow_non_loopback=True, tokens=[])
    with pytest.raises(ValueError, match="non-loopback"):
        validate_bind_and_auth(
            "10.0.0.5",
            allow_non_loopback=False,
            tokens=[TokenSpec(name="default", token=FULL_TOKEN, allow_tools=None)],
        )

    # run_server fails closed with no configured tokens.
    with pytest.raises(ValueError, match="unauthenticated non-loopback"):
        run_server(
            host="0.0.0.0",
            port=47910,
            token_file=None,
            tokens_file=None,
            tokens=None,
            command="npx",
            args=(),
            allow_non_loopback=True,
        )

    # CLI refuses non-loopback with missing token file.
    runner = CliRunner()
    missing_token = tmp_path / "does-not-exist.token"
    res_missing = runner.invoke(
        cli_main,
        [
            "serve",
            "--host",
            "0.0.0.0",
            "--allow-non-loopback",
            "--token-file",
            str(missing_token),
        ],
    )
    assert res_missing.exit_code != 0

    # CLI refuses non-loopback with empty tokens config.
    empty_tokens = tmp_path / "empty.toml"
    empty_tokens.write_text("[tokens]\n", encoding="utf-8")
    res_empty = runner.invoke(
        cli_main,
        [
            "serve",
            "--host",
            "0.0.0.0",
            "--allow-non-loopback",
            "--tokens-file",
            str(empty_tokens),
        ],
    )
    assert res_empty.exit_code != 0


def test_non_loopback_authenticated_startup_logs_host_and_scopes_without_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    started: list[tuple[str, int]] = []

    def fake_run_app(_app, *, host: str, port: int, **_kwargs) -> None:
        started.append((host, port))

    monkeypatch.setattr(web, "run_app", fake_run_app)

    tokens_toml = tmp_path / "tokens.toml"
    tokens_toml.write_text(
        textwrap.dedent(
            f"""
            [tokens.admin]
            token = "{FULL_TOKEN}"
            allow_tools = "*"

            [tokens.reader]
            token = "{READONLY_TOKEN}"
            preset = "read-only"
            """
        ).strip(),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(tokens_toml, 0o600)

    caplog.set_level(logging.INFO, logger="workiq_mcp_bridge")
    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "serve",
            "--host",
            "0.0.0.0",
            "--port",
            "47999",
            "--allow-non-loopback",
            "--tokens-file",
            str(tokens_toml),
        ],
    )
    assert res.exit_code == 0, res.output
    assert started == [("0.0.0.0", 47999)]

    logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "Non-loopback bind active on http://0.0.0.0:47999/mcp" in logs
    assert "Tailscale" in logs
    assert "TLS" in logs
    assert "admin=all" in logs
    assert "reader=read-only(7 tools)" in logs
    assert FULL_TOKEN not in logs
    assert READONLY_TOKEN not in logs


def test_cli_allow_tools_and_env_tokens_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_apps: list[web.Application] = []

    def fake_run_app(app: web.Application, **_kwargs) -> None:
        captured_apps.append(app)

    monkeypatch.setattr(web, "run_app", fake_run_app)

    token_file = tmp_path / "single.token"
    token_file.write_text(READONLY_TOKEN + "\n", encoding="utf-8")

    runner = CliRunner()
    res_single = runner.invoke(
        cli_main,
        [
            "serve",
            "--token-file",
            str(token_file),
            "--allow-tools",
            "read-only",
        ],
    )
    assert res_single.exit_code == 0, res_single.output
    assert len(captured_apps) == 1

    # WORKIQ_BRIDGE_TOKENS env var works without requiring DEFAULT_TOKEN_FILE.
    env_payload = json.dumps(
        [{"name": "env-ro", "token": CUSTOM_TOKEN, "preset": "read-only"}]
    )
    res_env = runner.invoke(
        cli_main,
        ["serve"],
        env={TOKENS_ENV_VAR: env_payload},
    )
    assert res_env.exit_code == 0, res_env.output
    assert len(captured_apps) == 2

    # Explicit empty allow_tools = [] denies all tools fail-closed.
    deny_all = TokenSpec(name="empty", token=CUSTOM_TOKEN, allow_tools=frozenset())
    assert deny_all.is_scoped is True
    assert deny_all.allows_tool("fetch") is False


# ---------------------------------------------------------------------------
# 3. Upstream schema-drop detection, single-flight restart, and backoff
# ---------------------------------------------------------------------------


def test_is_unknown_tool_error_matching() -> None:
    assert is_unknown_tool_error(-32602, "Unknown tool: 'fetch'") is True
    assert is_unknown_tool_error(-32602, "MCP error -32602: Tool fetch not found") is True
    assert is_unknown_tool_error(-32602, "No such tool: retrieve") is True
    assert is_unknown_tool_error(-32602, "Invalid params: missing required field 'url'") is False
    assert is_unknown_tool_error(-32601, "Unknown tool: 'fetch'") is False


async def test_schema_drop_unknown_tool_triggers_single_flight_restart_and_recovers(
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
        restart_backoff_base=0.05,
        restart_backoff_max=5.0,
        restart_max_consecutive=3,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)
    headers = _bearer(FULL_TOKEN, {"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. Baseline healthy call records initial PID (spawn_index == 1).
        r0 = await (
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
        first_payload = json.loads(r0["result"]["content"][0]["text"])
        assert first_payload["spawn_index"] == 1
        first_pid = first_payload["pid"]

        # 2. Simulate schema drop on spawn #1: upstream now returns -32602 Unknown tool: 'fetch'.
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_unknown_fetch_on_spawn"] = 1
        state_file.write_text(json.dumps(state), encoding="utf-8")

        # 3. Fire 4 concurrent requests: single-flight restart heals ALL 4 with only ONE restart!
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
            assert resp.status == 200
            return await resp.json()

        results = await asyncio.gather(*(do_fetch(i) for i in range(10, 14)))
        for body in results:
            assert "result" in body, body
            inner = json.loads(body["result"]["content"][0]["text"])
            assert inner["pid"] != first_pid
            assert inner["spawn_index"] == 2

        # Exactly 2 total spawns (initial + 1 single-flight recovery restart).
        final_state = json.loads(state_file.read_text(encoding="utf-8"))
        assert final_state["spawns"] == 2
        assert final_state["initialize"] == 2

        # /health reports restart count & safe reason without errors or secrets.
        health = await (await client.get("/health")).json()
        assert health["upstream_ready"] is True
        assert health["upstream_restarts"] == 1
        assert health["last_restart_reason"] == SCHEMA_DROP_UNKNOWN_TOOL_REASON
        assert "restart_circuit_open" not in health
        assert "last_error" not in health


async def test_unrecognized_tool_and_invalid_params_never_restart_upstream(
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
        # Unknown bogus tool never known to upstream -> no restart.
        r_bogus = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "totally_nonexistent_tool", "arguments": {}},
                },
                headers=headers,
            )
        ).json()
        assert r_bogus["error"]["code"] == -32602

        # Ordinary -32602 invalid params on a known tool -> no restart.
        r_params = await (
            await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"invalid_params": True}},
                },
                headers=headers,
            )
        ).json()
        assert r_params["error"]["code"] == -32602

        state = json.loads(state_file.read_text(encoding="utf-8"))
        assert state["spawns"] == 1
        assert supervisor.upstream_restarts == 0
        health = await (await client.get("/health")).json()
        assert "upstream_restarts" not in health
        assert "last_restart_reason" not in health


async def test_schema_drop_empty_tools_list_triggers_restart_and_recovers(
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
        restart_backoff_base=0.05,
    )
    app = create_app(supervisor, auth_token=FULL_TOKEN, warm_start=True)

    async with TestClient(TestServer(app)) as client:
        # Initially 3 tools are known.
        assert supervisor.tools_count == 3

        # Now spawn #1 drops tools/list to [].
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["drop_empty_on_spawn"] = 1
        state_file.write_text(json.dumps(state), encoding="utf-8")

        tools = await supervisor.list_tools(refresh=True)
        assert [t["name"] for t in tools] == ["fetch", "discover", "create_entity"]

        health = await (await client.get("/health")).json()
        assert health["upstream_ready"] is True
        assert health["tools_count"] == 3
        assert health["upstream_restarts"] == 1
        assert health["last_restart_reason"] == SCHEMA_DROP_EMPTY_TOOLS_REASON

    # A brand-new upstream that genuinely starts with 0 tools must NOT restart.
    empty_state_file = tmp_path / "empty_state.json"
    empty_state_file.write_text(json.dumps({"always_empty_tools": True}), encoding="utf-8")
    empty_sup = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script), str(empty_state_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    try:
        await empty_sup.start()
        assert await empty_sup.list_tools(refresh=True) == []
        assert empty_sup.upstream_restarts == 0
    finally:
        await empty_sup.close()


async def test_persistent_schema_drop_respects_backoff_and_circuit_breaker(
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
        # Enable persistent Unknown tool: 'fetch' across all spawns.
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["always_unknown_fetch"] = True
        state_file.write_text(json.dumps(state), encoding="utf-8")

        async def call_fetch(req_id: int) -> dict:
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

        # 1. First failure triggers restart #1 immediately; retry also fails with -32602.
        r1 = await call_fetch(1)
        assert r1["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 1
        assert supervisor.restart_circuit_open is False

        # 2. Immediate burst during backoff does NOT restart (prevents tight restart loop).
        for req_id in range(2, 7):
            r_burst = await call_fetch(req_id)
            assert r_burst["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 1

        # 3. After backoff elapses, restart #2 runs and trips the circuit breaker (max_consecutive=2).
        await asyncio.sleep(0.15)
        r_trip = await call_fetch(7)
        assert r_trip["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 2
        assert supervisor.restart_circuit_open is True

        health_open = await (await client.get("/health")).json()
        assert health_open["upstream_restarts"] == 2
        assert health_open["last_restart_reason"] == SCHEMA_DROP_UNKNOWN_TOOL_REASON
        assert health_open["restart_circuit_open"] is True

        # 4. Calls during circuit cooldown do NOT trigger further restarts.
        await asyncio.sleep(0.15)
        r_cooled = await call_fetch(8)
        assert r_cooled["error"]["code"] == -32602
        assert supervisor.upstream_restarts == 2

        # 5. Once upstream recovers, a healthy call clears the circuit breaker flag.
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["always_unknown_fetch"] = False
        state_file.write_text(json.dumps(state), encoding="utf-8")

        r_ok = await call_fetch(9)
        assert r_ok["result"]["isError"] is False
        assert supervisor.restart_circuit_open is False
        health_closed = await (await client.get("/health")).json()
        assert health_closed["upstream_restarts"] == 2
        assert "restart_circuit_open" not in health_closed
