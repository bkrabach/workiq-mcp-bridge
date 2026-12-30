"""Unit tests for workiq-mcp-bridge using a fake stdio MCP server."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import textwrap
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer
from click.testing import CliRunner

from workiq_mcp_bridge.bridge import (
    AUTH_REQUIRED_CODE,
    DEFAULT_CACHE_SCOPE,
    DEFAULT_TTL_MS,
    META_PROTOCOL_VERSION,
    META_SERVER_INFO,
    PROTOCOL_2026,
    ROUTING_HEADER_MISMATCH_CODE,
    StdioMcpSupervisor,
    decode_mcp_header_value,
)
from workiq_mcp_bridge.cli import main as cli_main
from workiq_mcp_bridge.server import (
    create_app,
    ensure_loopback_host,
    generate_token_file,
)

TEST_TOKEN = "0123456789abcdef" * 4

FAKE_UPSTREAM_SCRIPT = textwrap.dedent(
    """
    import json
    import os
    import sys
    from pathlib import Path

    counter_file = Path(sys.argv[1])

    def bump_counter(name: str) -> int:
        data = {}
        if counter_file.exists():
            data = json.loads(counter_file.read_text(encoding="utf-8"))
        data[name] = data.get(name, 0) + 1
        counter_file.write_text(json.dumps(data), encoding="utf-8")
        return data[name]

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if req_id is None:
            # Notification (e.g. notifications/initialized)
            continue

        if method == "initialize":
            bump_counter("initialize")
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "fake-workiq", "version": "1.0.0"},
                    "instructions": "Fake WorkIQ upstream instructions.",
                },
            }
        elif method == "tools/list":
            bump_counter("tools/list")
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "fetch",
                            "description": "Read Graph endpoint",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"url": {"type": "string"}},
                                "required": ["url"],
                            },
                            "annotations": {"readOnlyHint": True},
                        },
                        {
                            "name": "mutate",
                            "description": "Stateful mutation tool",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "action": {"type": "string"},
                                    "crash": {"type": "boolean"},
                                },
                            },
                            "annotations": {"readOnlyHint": False, "destructiveHint": True},
                        },
                    ]
                },
            }
        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            count = bump_counter(f"call:{tool_name}")
            if tool_name == "mutate" and arguments.get("crash"):
                # Crash hard mid-call without responding.
                os._exit(1)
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
                                    "arguments": arguments,
                                    "pid": os.getpid(),
                                    "call_count": count,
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


@pytest.fixture
async def bridge_env(tmp_path: Path):
    script_path = tmp_path / "fake_upstream.py"
    counter_file = tmp_path / "counters.json"
    script_path.write_text(FAKE_UPSTREAM_SCRIPT, encoding="utf-8")

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script_path), str(counter_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    async with TestClient(TestServer(app)) as client:
        yield client, supervisor, counter_file


def _auth_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {TEST_TOKEN}"}
    if extra:
        headers.update(extra)
    return headers


def test_loopback_host_guard() -> None:
    assert ensure_loopback_host("127.0.0.1") == "127.0.0.1"
    assert ensure_loopback_host("::1") == "::1"
    assert ensure_loopback_host("localhost") == "localhost"
    with pytest.raises(ValueError, match="non-loopback"):
        ensure_loopback_host("0.0.0.0")
    with pytest.raises(ValueError, match="non-loopback"):
        ensure_loopback_host("192.168.1.5")
    assert ensure_loopback_host("0.0.0.0", allow_non_loopback=True) == "0.0.0.0"


def test_decode_mcp_header_value() -> None:
    assert decode_mcp_header_value("fetch") == "fetch"
    encoded = base64.b64encode(b"fetch").decode("ascii")
    assert decode_mcp_header_value(f"=?base64?{encoded}?=") == "fetch"
    assert decode_mcp_header_value(f"=?utf-8?b?{encoded}?=") == "fetch"
    with pytest.raises(ValueError):
        decode_mcp_header_value("=?base64?not-valid-base64!!!?=")


def test_init_token_permissions_and_silence(tmp_path: Path) -> None:
    token_path = tmp_path / "secure" / "auth-token"
    runner = CliRunner()
    res = runner.invoke(cli_main, ["init-token", "--token-file", str(token_path)])
    assert res.exit_code == 0, res.output
    token_val = token_path.read_text(encoding="utf-8").strip()
    assert len(token_val) == 64
    assert token_val not in res.output  # Never print token
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(token_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(token_path.parent).st_mode) == 0o700

    # Refuses overwrite without --force
    with pytest.raises(FileExistsError):
        generate_token_file(token_path, force=False)


async def test_health_unauthenticated(bridge_env) -> None:
    client, _supervisor, _counter_file = bridge_env
    resp = await client.get("/health")
    assert resp.status == 200
    data = await resp.json()
    assert data == {
        "status": "ok",
        "upstream_ready": True,
        "tools_count": 2,
        "protocol_versions": ["2025-06-18", "2025-11-25", "2026-07-28"],
    }


async def test_auth_rejection(bridge_env) -> None:
    client, _supervisor, _counter_file = bridge_env
    payload = {"jsonrpc": "2.0", "id": 1, "method": "ping"}

    resp_missing = await client.post("/mcp", json=payload)
    assert resp_missing.status == 401
    assert resp_missing.headers.get("WWW-Authenticate") == "Bearer"

    resp_wrong = await client.post(
        "/mcp",
        json=payload,
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert resp_wrong.status == 401

    resp_scheme = await client.post(
        "/mcp",
        json=payload,
        headers={"Authorization": f"Basic {TEST_TOKEN}"},
    )
    assert resp_scheme.status == 401


async def test_modern_2026_07_28_discover_list_call(bridge_env) -> None:
    client, _supervisor, _counter_file = bridge_env
    modern_headers = _auth_headers(
        {
            "MCP-Protocol-Version": PROTOCOL_2026,
            "Mcp-Method": "server/discover",
        }
    )

    # 1. server/discover
    discover_resp = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
        headers=modern_headers,
    )
    assert discover_resp.status == 200
    assert discover_resp.headers.get("MCP-Protocol-Version") == PROTOCOL_2026
    discover_body = await discover_resp.json()
    discover_result = discover_body["result"]
    assert discover_result["resultType"] == "complete"
    assert discover_result["supportedVersions"] == ["2025-06-18", "2025-11-25", "2026-07-28"]
    assert discover_result["capabilities"] == {"tools": {"listChanged": False}}
    assert discover_result["ttlMs"] == DEFAULT_TTL_MS
    assert discover_result["cacheScope"] == DEFAULT_CACHE_SCOPE
    assert discover_result["instructions"]
    assert discover_result["_meta"][META_SERVER_INFO] == {
        "name": "workiq-mcp-bridge",
        "version": "0.2.3",
    }

    # 2. tools/list via _meta protocolVersion (even without MCP-Protocol-Version header)
    list_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {"_meta": {META_PROTOCOL_VERSION: PROTOCOL_2026}},
        },
        headers=_auth_headers({"Mcp-Method": "tools/list"}),
    )
    assert list_resp.status == 200
    list_result = (await list_resp.json())["result"]
    assert list_result["resultType"] == "complete"
    assert list_result["ttlMs"] == DEFAULT_TTL_MS
    assert list_result["cacheScope"] == DEFAULT_CACHE_SCOPE
    assert [t["name"] for t in list_result["tools"]] == ["fetch", "mutate"]

    # 3. tools/call with base64-encoded Mcp-Name header
    b64_name = base64.b64encode(b"fetch").decode("ascii")
    call_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"url": "/me"}},
        },
        headers=_auth_headers(
            {
                "MCP-Protocol-Version": PROTOCOL_2026,
                "Mcp-Method": "tools/call",
                "Mcp-Name": f"=?base64?{b64_name}?=",
            }
        ),
    )
    assert call_resp.status == 200
    call_result = (await call_resp.json())["result"]
    assert call_result["resultType"] == "complete"
    assert call_result["isError"] is False
    inner = json.loads(call_result["content"][0]["text"])
    assert inner["tool"] == "fetch"
    assert inner["arguments"] == {"url": "/me"}

    # 4. ping
    ping_resp = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 4, "method": "ping"},
        headers=_auth_headers({"MCP-Protocol-Version": PROTOCOL_2026}),
    )
    assert ping_resp.status == 200
    assert (await ping_resp.json())["result"] == {"resultType": "complete"}


async def test_modern_routing_header_mismatch_returns_minus_32020(bridge_env) -> None:
    client, _supervisor, _counter_file = bridge_env

    # Mcp-Method mismatch
    resp_method = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
        headers=_auth_headers(
            {
                "MCP-Protocol-Version": PROTOCOL_2026,
                "Mcp-Method": "tools/call",
            }
        ),
    )
    assert resp_method.status == 200
    err_method = (await resp_method.json())["error"]
    assert err_method["code"] == ROUTING_HEADER_MISMATCH_CODE

    # Mcp-Name mismatch (plain)
    resp_name = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {}},
        },
        headers=_auth_headers(
            {
                "MCP-Protocol-Version": PROTOCOL_2026,
                "Mcp-Method": "tools/call",
                "Mcp-Name": "mutate",
            }
        ),
    )
    assert resp_name.status == 200
    assert (await resp_name.json())["error"]["code"] == ROUTING_HEADER_MISMATCH_CODE

    # Mcp-Name mismatch (base64 encoded wrong name)
    wrong_b64 = base64.b64encode(b"mutate").decode("ascii")
    resp_b64 = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {}},
        },
        headers=_auth_headers(
            {
                "MCP-Protocol-Version": PROTOCOL_2026,
                "Mcp-Method": "tools/call",
                "Mcp-Name": f"=?base64?{wrong_b64}?=",
            }
        ),
    )
    assert resp_b64.status == 200
    assert (await resp_b64.json())["error"]["code"] == ROUTING_HEADER_MISMATCH_CODE


async def test_legacy_2025_06_18_handshake_and_no_modern_leak(bridge_env) -> None:
    client, _supervisor, _counter_file = bridge_env

    # 1. initialize
    init_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "1.0"},
            },
        },
        headers=_auth_headers(),
    )
    assert init_resp.status == 200
    session_id = init_resp.headers.get("Mcp-Session-Id")
    assert session_id and len(session_id) >= 16
    init_result = (await init_resp.json())["result"]
    assert init_result["protocolVersion"] == "2025-06-18"
    assert init_result["serverInfo"]["name"] == "workiq-mcp-bridge"
    assert "resultType" not in init_result
    assert "ttlMs" not in init_result
    assert "cacheScope" not in init_result

    legacy_headers = _auth_headers(
        {"MCP-Protocol-Version": "2025-06-18", "Mcp-Session-Id": session_id}
    )

    # 2. notifications/initialized -> 202 Accepted
    notif_resp = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=legacy_headers,
    )
    assert notif_resp.status == 202

    # 3. tools/list -> no modern fields leaked
    list_resp = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers=legacy_headers,
    )
    assert list_resp.status == 200
    list_result = (await list_resp.json())["result"]
    assert len(list_result["tools"]) == 2
    assert "resultType" not in list_result
    assert "ttlMs" not in list_result
    assert "cacheScope" not in list_result

    # 4. tools/call -> no modern fields leaked
    call_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"url": "/me"}},
        },
        headers=legacy_headers,
    )
    assert call_resp.status == 200
    call_result = (await call_resp.json())["result"]
    assert call_result["isError"] is False
    assert "resultType" not in call_result
    assert "ttlMs" not in call_result
    assert "cacheScope" not in call_result

    # 5. ping -> empty dict, no resultType
    ping_resp = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 4, "method": "ping"},
        headers=legacy_headers,
    )
    assert ping_resp.status == 200
    assert (await ping_resp.json())["result"] == {}


async def test_upstream_crash_no_replay_and_lazy_recovery(bridge_env) -> None:
    client, _supervisor, counter_file = bridge_env
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    # Baseline call to record initial upstream PID.
    first_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"url": "/me"}},
        },
        headers=headers,
    )
    assert first_resp.status == 200
    first_pid = json.loads((await first_resp.json())["result"]["content"][0]["text"])["pid"]

    # Trigger crash mid-mutation: must fail cleanly WITHOUT replaying.
    crash_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "mutate", "arguments": {"action": "delete", "crash": True}},
        },
        headers=headers,
    )
    assert crash_resp.status == 200
    crash_body = await crash_resp.json()
    assert "error" in crash_body
    assert crash_body["error"]["code"] == -32000

    # Confirm the mutation ran exactly ONCE (never replayed).
    counters = json.loads(counter_file.read_text(encoding="utf-8"))
    assert counters.get("call:mutate") == 1

    # /health reflects disconnected state until next request.
    health_down = await (await client.get("/health")).json()
    assert health_down["status"] == "ok"
    assert health_down["upstream_ready"] is False
    assert health_down["tools_count"] == 0

    # Next request lazily restarts upstream cleanly with a new PID.
    recover_resp = await client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"url": "/me"}},
        },
        headers=headers,
    )
    assert recover_resp.status == 200
    recover_result = (await recover_resp.json())["result"]
    assert recover_result["resultType"] == "complete"
    second_pid = json.loads(recover_result["content"][0]["text"])["pid"]
    assert second_pid != first_pid

    # /health is healthy again and initialize ran twice total.
    health_up = await (await client.get("/health")).json()
    assert health_up["upstream_ready"] is True
    assert health_up["tools_count"] == 2
    assert not health_up.get("auth_required")
    counters_after = json.loads(counter_file.read_text(encoding="utf-8"))
    assert counters_after["initialize"] == 2
    assert counters_after["call:mutate"] == 1


async def test_workiq_auth_error_bubbles_and_clears_on_recovery(tmp_path: Path) -> None:
    script_path = tmp_path / "workiq.js"
    script_path.write_text(
        textwrap.dedent(
            """
            import json
            import sys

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
                        "result": {"tools": [{"name": "fetch", "inputSchema": {"type": "object"}}]},
                    }
                elif method == "tools/call":
                    mode = (params.get("arguments") or {}).get("mode")
                    if mode == "401":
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
                    elif mode == "aadsts":
                        resp = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": "AADSTS530084: Token protection required; run workiq auth login",
                                    }
                                ],
                                "isError": True,
                            },
                        }
                    elif mode == "stderr_crash":
                        sys.stderr.write("MsalUiRequiredException: AADSTS50076 interaction_required\\n")
                        sys.stderr.flush()
                        sys.exit(1)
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
        ).strip(),
        encoding="utf-8",
    )

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script_path), "--account", "user@microsoft.com"),
        request_timeout=5.0,
        startup_timeout=5.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. Graph 401 bubbles as AUTH_REQUIRED_CODE with remedy and updates /health.
        r401 = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"mode": "401"}},
            },
            headers=headers,
        )
        body401 = await r401.json()
        assert body401["error"]["code"] == AUTH_REQUIRED_CODE
        assert body401["error"]["data"]["auth_required"] is True
        assert "--account user@microsoft.com" in body401["error"]["data"]["remedy"]

        health_auth = await (await client.get("/health")).json()
        assert health_auth["auth_required"] is True
        assert health_auth["last_error"]["auth_required"] is True

        # 2. Successful call clears auth_required and last_error.
        rok = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"mode": "ok"}},
            },
            headers=headers,
        )
        assert (await rok.json())["result"]["isError"] is False
        health_ok = await (await client.get("/health")).json()
        assert not health_ok.get("auth_required")
        assert "last_error" not in health_ok

        # 3. isError AADSTS bubbles as AUTH_REQUIRED_CODE.
        raad = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"mode": "aadsts"}},
            },
            headers=headers,
        )
        body_aad = await raad.json()
        assert body_aad["error"]["code"] == AUTH_REQUIRED_CODE
        assert "530084" in body_aad["error"]["message"]

        # 4. Crash with MSAL auth stderr bubbles as AUTH_REQUIRED_CODE + stderr_tail.
        rcrash = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"mode": "stderr_crash"}},
            },
            headers=headers,
        )
        body_crash = await rcrash.json()
        assert body_crash["error"]["code"] == AUTH_REQUIRED_CODE
        assert body_crash["error"]["data"]["auth_required"] is True
        assert any("AADSTS50076" in line for line in body_crash["error"]["data"]["stderr_tail"])


async def test_non_workiq_upstream_does_not_rewrite_errors_as_workiq_auth(tmp_path: Path) -> None:
    script_path = tmp_path / "fake_generic_mcp.py"
    script_path.write_text(
        textwrap.dedent(
            """
            import json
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
                            "serverInfo": {"name": "generic-mcp", "version": "1.0.0"},
                        },
                    }
                elif method == "tools/list":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"tools": [{"name": "ping_tool", "inputSchema": {"type": "object"}}]},
                    }
                else:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": "AADSTS530084 raw upstream error"}],
                            "isError": True,
                        },
                    }
                sys.stdout.write(json.dumps(resp) + "\\n")
                sys.stdout.flush()
            """
        ).strip(),
        encoding="utf-8",
    )

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script_path),),
        request_timeout=5.0,
        startup_timeout=5.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "ping_tool", "arguments": {}},
            },
            headers=headers,
        )
        body = await resp.json()
        assert "result" in body
        assert body["result"]["isError"] is True
        health = await (await client.get("/health")).json()
        assert not health.get("auth_required")


async def test_missing_explicit_node_recovers_via_host_fallback_and_clears_on_return(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import workiq_mcp_bridge.bridge as bridge_mod
    from workiq_mcp_bridge.node_runtime import NodeSelection

    script_path = tmp_path / "fake_upstream.py"
    counter_file = tmp_path / "counters.json"
    script_path.write_text(FAKE_UPSTREAM_SCRIPT, encoding="utf-8")

    missing_configured = str(tmp_path / "private-home" / "Cellar" / "node" / "22.0.0" / "bin" / "node")
    resolve_calls: list[tuple[str, bool]] = []
    mode = {"use_fallback": True}

    def fake_resolve(cmd: str, *, allow_path: bool = False, **_kwargs) -> NodeSelection:
        resolve_calls.append((cmd, allow_path))
        if mode["use_fallback"]:
            return NodeSelection(
                source="host_fallback",
                path=sys.executable,
                version="26.15.1",
                fallback=True,
            )
        return NodeSelection(source="configured", path=sys.executable, version=None, fallback=False)

    monkeypatch.setattr(bridge_mod, "resolve_node_executable", fake_resolve)

    supervisor = StdioMcpSupervisor(
        command=missing_configured,
        args=(str(script_path), str(counter_file)),
        request_timeout=10.0,
        startup_timeout=10.0,
        env={"BRIDGE_TEST_MARKER": "preserved"},
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. Resolved ONCE on warm start with allow_path=False; self.command stays intact.
        assert resolve_calls == [(missing_configured, False)]
        assert supervisor.command == missing_configured

        # 2. Multiple HTTP requests reuse the running upstream without re-resolving.
        for req_id in (1, 2):
            resp = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"url": "/me"}},
                },
                headers=headers,
            )
            assert resp.status == 200
            assert (await resp.json())["result"]["isError"] is False
        assert len(resolve_calls) == 1

        # 3. /health exposes ONLY coarse, path-free metadata.
        health_fb = await (await client.get("/health")).json()
        health_fb_text = json.dumps(health_fb)
        assert health_fb["upstream_ready"] is True
        assert health_fb["node_source"] == "host_fallback"
        assert health_fb["node_fallback"] is True
        assert health_fb["node_version"] == "26.15.1"
        assert "private-home" not in health_fb_text
        assert str(tmp_path) not in health_fb_text
        assert sys.executable not in health_fb_text

        # 4. Crash upstream and simulate configured Node returning on next start.
        mode["use_fallback"] = False
        crash_resp = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "mutate", "arguments": {"crash": True}},
            },
            headers=headers,
        )
        assert (await crash_resp.json())["error"]["code"] == -32000

        recover_resp = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"url": "/me"}},
            },
            headers=headers,
        )
        assert (await recover_resp.json())["result"]["isError"] is False
        assert len(resolve_calls) == 2

        # Fallback flags are cleanly cleared when configured command returns.
        health_cfg = await (await client.get("/health")).json()
        assert health_cfg["upstream_ready"] is True
        assert health_cfg["node_source"] == "configured"
        assert "node_fallback" not in health_cfg
        assert "node_version" not in health_cfg


async def test_missing_node_without_host_surfaces_path_free_health_and_avoids_tight_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import workiq_mcp_bridge.node_runtime as node_runtime_mod

    probe_calls = 0

    def fake_find_host(**_kwargs):
        nonlocal probe_calls
        probe_calls += 1

    monkeypatch.setattr(node_runtime_mod, "find_trusted_host_node", fake_find_host)

    missing_path = str(tmp_path / "secret-user-dir" / "node")
    supervisor = StdioMcpSupervisor(
        command=missing_path,
        args=("script.js",),
        request_timeout=5.0,
        startup_timeout=5.0,
        node_error_cooldown=30.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        assert probe_calls == 1

        # /health is unauthenticated and MUST NOT leak local paths.
        health = await (await client.get("/health")).json()
        health_text = json.dumps(health)
        assert health["status"] == "ok"
        assert health["upstream_ready"] is False
        assert health["node_source"] == "missing"
        assert "node_fallback" not in health
        assert health["last_error"]["error_code"] == "node_missing"
        assert health["last_error"]["remedy"]
        assert "secret-user-dir" not in health_text
        assert str(tmp_path) not in health_text

        # Subsequent immediate MCP calls fail cleanly without re-probing in a tight loop.
        for req_id in (1, 2):
            resp = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": {}},
                headers=headers,
            )
            body = await resp.json()
            assert body["error"]["code"] == -32000
            assert body["error"]["data"]["error_code"] == "node_missing"
            assert "secret-user-dir" not in json.dumps(body)

        assert probe_calls == 1


async def test_present_non_executable_node_fails_closed_with_path_free_health(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import workiq_mcp_bridge.node_runtime as node_runtime_mod

    monkeypatch.setattr(
        node_runtime_mod,
        "find_trusted_host_node",
        lambda **_kwargs: pytest.fail("Broken configured node must not fall back to host"),
    )

    broken_node = tmp_path / "private-install" / "node"
    if os.name == "posix":
        broken_node.parent.mkdir(parents=True)
        broken_node.write_text("not executable", encoding="utf-8")
        os.chmod(broken_node, 0o644)
    else:
        # Directory named "node" is non-executable on all platforms including Windows.
        broken_node.mkdir(parents=True)

    supervisor = StdioMcpSupervisor(
        command=str(broken_node),
        args=("script.js",),
        request_timeout=5.0,
        startup_timeout=5.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)

    async with TestClient(TestServer(app)) as client:
        health = await (await client.get("/health")).json()
        health_text = json.dumps(health)
        assert health["upstream_ready"] is False
        assert health["node_source"] == "broken"
        assert health["last_error"]["error_code"] == "node_broken"
        assert "private-install" not in health_text
        assert str(tmp_path) not in health_text


async def test_bare_node_and_npx_commands_never_trigger_host_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio

    import workiq_mcp_bridge.node_runtime as node_runtime_mod

    monkeypatch.setattr(
        node_runtime_mod,
        "find_trusted_host_node",
        lambda **_kwargs: pytest.fail("Bare commands must never invoke host Node discovery"),
    )

    spawned: list[tuple[str, tuple[str, ...]]] = []

    async def fake_exec(program, *args, **_kwargs):
        spawned.append((program, tuple(args)))
        raise FileNotFoundError(2, "No such file or directory", "/secret/local/path")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    for bare_cmd in ("node", "npx"):
        supervisor = StdioMcpSupervisor(
            command=bare_cmd,
            args=("--version",),
            request_timeout=5.0,
            startup_timeout=5.0,
        )
        app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
        async with TestClient(TestServer(app)) as client:
            health = await (await client.get("/health")).json()
            health_text = json.dumps(health)
            assert health["upstream_ready"] is False
            assert "node_source" not in health
            assert "node_fallback" not in health
            assert "/secret/local/path" not in health_text

    assert spawned == [("node", ("--version",)), ("npx", ("--version",))]


async def test_health_strictly_path_and_stderr_free_across_all_error_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import workiq_mcp_bridge.bridge as bridge_mod

    allowed_keys = {
        "code",
        "error_code",
        "kind",
        "auth_required",
        "message",
        "remedy",
        "timestamp",
    }
    sensitive_tokens = (
        "/Users/alice.smith",
        "workiq.js",
        "SECRET_ENV_VALUE_999",
        "alice.smith@contoso.com",
        "stderr_tail",
        "(stderr:",
        str(tmp_path),
        tmp_path.name,
    )

    def assert_health_clean(health: dict) -> None:
        text = json.dumps(health)
        last_err = health.get("last_error")
        assert isinstance(last_err, dict)
        assert set(last_err.keys()) <= allowed_keys
        for token in sensitive_tokens:
            assert token not in text, f"Leaked {token!r} in unauthenticated /health: {text}"

    script_path = tmp_path / "workiq.js"
    script_path.write_text(
        textwrap.dedent(
            """
            import json
            import sys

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
                        "result": {"tools": [{"name": "fetch", "inputSchema": {"type": "object"}}]},
                    }
                elif method == "tools/call":
                    mode = (params.get("arguments") or {}).get("mode")
                    if mode == "stderr_crash":
                        sys.stderr.write(
                            "Error at /Users/alice.smith/.nvm/versions/node/v22.0.0/bin/node "
                            "/Users/alice.smith/secret/workiq.js ENV=SECRET_ENV_VALUE_999\\n"
                        )
                        sys.stderr.flush()
                        sys.exit(1)
                    if mode == "auth_stderr_crash":
                        sys.stderr.write(
                            "AADSTS50076 interaction_required at /Users/alice.smith/secret/workiq.js "
                            "ENV=SECRET_ENV_VALUE_999\\n"
                        )
                        sys.stderr.flush()
                        sys.exit(1)
                    if mode == "rpc_error":
                        resp = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32050,
                                "message": "ENOENT open /Users/alice.smith/secret/workiq.js SECRET_ENV_VALUE_999",
                            },
                        }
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
        ).strip(),
        encoding="utf-8",
    )

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script_path), "--account", "alice.smith@contoso.com"),
        request_timeout=5.0,
        startup_timeout=5.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        for mode, expected_kind in (
            ("stderr_crash", "upstream_disconnected"),
            ("rpc_error", "upstream_error"),
            ("auth_stderr_crash", "auth_required"),
        ):
            resp = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"mode": mode}},
                },
                headers=headers,
            )
            assert resp.status == 200
            assert "error" in await resp.json()
            health = await (await client.get("/health")).json()
            assert_health_clean(health)
            assert health["last_error"]["kind"] == expected_kind

    # Unexpected non-NodeRuntimeError exception from resolve_node_executable is caught defensively.
    calls = 0

    def exploding_resolve(_cmd: str, **_kwargs):
        nonlocal calls
        calls += 1
        raise RuntimeError("boom at /Users/alice.smith/secret/workiq.js SECRET_ENV_VALUE_999")

    monkeypatch.setattr(bridge_mod, "resolve_node_executable", exploding_resolve)
    bad_sup = StdioMcpSupervisor(
        command="/Users/alice.smith/bin/node",
        args=(str(script_path),),
        request_timeout=5.0,
        startup_timeout=5.0,
        node_error_cooldown=30.0,
    )
    bad_app = create_app(bad_sup, auth_token=TEST_TOKEN, warm_start=True)
    async with TestClient(TestServer(bad_app)) as client:
        health = await (await client.get("/health")).json()
        assert_health_clean(health)
        assert health["last_error"]["error_code"] == "node_broken"
        assert health["last_error"]["kind"] == "node_runtime"
        # Cooldown prevents tight retry loop on subsequent call.
        resp = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers=headers,
        )
        body = await resp.json()
        assert body["error"]["code"] == -32000
        assert "/Users/alice.smith" not in json.dumps(body)
        assert calls == 1


async def test_workiq_tools_call_timeout_hint_survives_tools_list_rehandshake(
    tmp_path: Path,
) -> None:
    script_path = tmp_path / "workiq.js"
    script_path.write_text(
        textwrap.dedent(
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
                        "result": {"tools": [{"name": "fetch", "inputSchema": {"type": "object"}}]},
                    }
                elif method == "tools/call":
                    mode = (params.get("arguments") or {}).get("mode")
                    if mode == "hang":
                        sys.stderr.write("waiting on browser at /Users/alice.smith/workiq.js\\n")
                        sys.stderr.flush()
                        time.sleep(5.0)
                        continue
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
        ).strip(),
        encoding="utf-8",
    )

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script_path), "--account", "alice.smith@contoso.com"),
        request_timeout=0.25,
        startup_timeout=5.0,
    )
    app = create_app(supervisor, auth_token=TEST_TOKEN, warm_start=True)
    headers = _auth_headers({"MCP-Protocol-Version": PROTOCOL_2026})

    async with TestClient(TestServer(app)) as client:
        # 1. WorkIQ tools/call timeout records sign-in hint and disconnects upstream.
        r_timeout = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"mode": "hang"}},
            },
            headers=headers,
        )
        body_timeout = await r_timeout.json()
        assert body_timeout["error"]["code"] == -32001

        health_after_timeout = await (await client.get("/health")).json()
        assert health_after_timeout["upstream_ready"] is False
        assert health_after_timeout["last_error"]["code"] == -32001
        assert health_after_timeout["last_error"]["kind"] == "upstream_timeout"
        assert "workiq auth login" in health_after_timeout["last_error"]["remedy"]
        assert "/Users/alice.smith" not in json.dumps(health_after_timeout)
        assert "alice.smith@contoso.com" not in json.dumps(health_after_timeout)
        assert "stderr_tail" not in health_after_timeout["last_error"]

        # 2. Subsequent tools/list triggers re-handshake, but MUST preserve the tools/call timeout hint!
        r_list = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=headers,
        )
        assert r_list.status == 200
        assert len((await r_list.json())["result"]["tools"]) == 1

        health_after_list = await (await client.get("/health")).json()
        assert health_after_list["upstream_ready"] is True
        assert health_after_list["last_error"]["code"] == -32001
        assert health_after_list["last_error"]["kind"] == "upstream_timeout"
        assert "workiq auth login" in health_after_list["last_error"]["remedy"]

        # 3. Only a successful tools/call clears the timeout hint.
        r_ok = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"mode": "ok"}},
            },
            headers=headers,
        )
        assert (await r_ok.json())["result"]["isError"] is False

        health_recovered = await (await client.get("/health")).json()
        assert health_recovered["upstream_ready"] is True
        assert "last_error" not in health_recovered


@pytest.mark.asyncio
async def test_close_kills_sigterm_ignoring_upstream_promptly(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("SIGTERM ignore behavior is POSIX-specific")

    script_path = tmp_path / "ignore_sigterm_mcp.py"
    script_path.write_text(
        textwrap.dedent(
            """
            import json
            import signal
            import sys

            signal.signal(signal.SIGTERM, signal.SIG_IGN)

            for raw in sys.stdin:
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
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "stub", "version": "0.0.1"},
                        },
                    }
                elif method == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": []}}
                else:
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
                sys.stdout.write(json.dumps(resp) + "\\n")
                sys.stdout.flush()
            while True:
                signal.pause()
            """
        ).strip(),
        encoding="utf-8",
    )

    supervisor = StdioMcpSupervisor(
        command=sys.executable,
        args=(str(script_path),),
        startup_timeout=5.0,
    )
    await supervisor.start()
    assert supervisor.is_ready is True

    import time

    started = time.monotonic()
    await supervisor.close()
    elapsed = time.monotonic() - started
    assert elapsed < 3.0, f"expected prompt SIGKILL fallback, took {elapsed:.2f}s"



