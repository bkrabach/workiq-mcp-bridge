"""Hermetic unit tests for workiq_mcp_bridge.node_runtime."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from workiq_mcp_bridge.node_runtime import (
    MIN_NODE_MAJOR,
    NodeProbeResult,
    NodeRuntimeError,
    discover_node_candidates,
    find_trusted_host_node,
    format_node_version,
    is_explicit_node_path,
    is_trusted_node_path,
    parse_node_version,
    probe_node_executable,
    resolve_node_executable,
)


def _fake_stat(mode: int, uid: int = 0, gid: int = 0) -> SimpleNamespace:
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


def test_parse_node_version_strict() -> None:
    assert MIN_NODE_MAJOR == 22
    assert parse_node_version("v22.0.0") == (22, 0, 0)
    assert parse_node_version("v26.15.1\n") == (26, 15, 1)
    assert format_node_version((26, 15, 1)) == "26.15.1"

    # Reject missing v, partial semver, pre-releases, trailing text, empty.
    for bad in ("22.0.0", "v22.0", "v22", "v22.0.0-rc.1", "v24.1.0-nightly.1", "v22.0.0 extra", ""):
        assert parse_node_version(bad) is None


def test_is_explicit_node_path() -> None:
    # Explicit Node paths trigger handling.
    assert is_explicit_node_path("/opt/homebrew/bin/node") is True
    assert is_explicit_node_path("/usr/local/bin/NODE") is True
    assert is_explicit_node_path("./node") is True
    assert is_explicit_node_path(r"C:\Program Files\nodejs\node.exe") is True
    assert is_explicit_node_path(r"C:\Program Files\nodejs\NODE.EXE") is True

    # Bare commands and non-Node paths must NEVER trigger Node fallback.
    for untouched in (
        "",
        "node",
        "node.exe",
        "NODE",
        "npx",
        "workiq",
        "python3",
        "/opt/homebrew/bin/npx",
        "/usr/bin/python3",
        "/opt/homebrew/bin/workiq",
        r"C:\Program Files\nodejs\npx.cmd",
        "/opt/homebrew/bin/node/",
        "/opt/homebrew/bin/node\x00",
    ):
        assert is_explicit_node_path(untouched) is False


def test_is_trusted_node_path_posix_ownership_and_permissions() -> None:
    euid = 501
    admin_gid = 80
    staff_gid = 20

    def run_trust(
        target: str,
        *,
        stats: dict[str, SimpleNamespace],
        lstats: dict[str, SimpleNamespace] | None = None,
        realpaths: dict[str, str] | None = None,
        cwd: str = "/workspace/project",
        temp_dirs: tuple[str, ...] = ("/tmp", "/private/tmp"),
        executable: bool = True,
    ) -> bool:
        lstat_map = lstats or stats
        rp_map = realpaths or {}
        return is_trusted_node_path(
            target,
            platform="darwin",
            env={},
            cwd=cwd,
            temp_dirs=temp_dirs,
            euid=euid,
            allowed_group_write_gids=(0, admin_gid),
            stat_fn=lambda p: stats[str(p)],
            lstat_fn=lambda p: lstat_map[str(p)],
            realpath_fn=lambda p: rp_map.get(p, p),
            access_fn=lambda _p, _m: executable,
        )

    base_dirs = {
        "/": _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0),
        "/opt": _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0),
        "/opt/homebrew": _fake_stat(stat.S_IFDIR | 0o755, uid=euid, gid=admin_gid),
        "/opt/homebrew/Cellar": _fake_stat(stat.S_IFDIR | 0o775, uid=euid, gid=admin_gid),
        "/opt/homebrew/Cellar/node": _fake_stat(stat.S_IFDIR | 0o755, uid=euid, gid=admin_gid),
        "/opt/homebrew/Cellar/node/26.15.1": _fake_stat(
            stat.S_IFDIR | 0o755, uid=euid, gid=admin_gid
        ),
        "/opt/homebrew/Cellar/node/26.15.1/bin": _fake_stat(
            stat.S_IFDIR | 0o755, uid=euid, gid=admin_gid
        ),
        "/opt/homebrew/Cellar/node/26.15.1/bin/node": _fake_stat(
            stat.S_IFREG | 0o555, uid=euid, gid=admin_gid
        ),
        "/opt/homebrew/bin": _fake_stat(stat.S_IFDIR | 0o755, uid=euid, gid=admin_gid),
    }

    # 1. Trusted Homebrew symlink with group-writable admin Cellar dir -> ALLOWED.
    symlink_lstats = {
        **base_dirs,
        "/opt/homebrew/bin/node": _fake_stat(stat.S_IFLNK | 0o777, uid=euid, gid=admin_gid),
    }
    assert (
        run_trust(
            "/opt/homebrew/bin/node",
            stats=base_dirs,
            lstats=symlink_lstats,
            realpaths={"/opt/homebrew/bin/node": "/opt/homebrew/Cellar/node/26.15.1/bin/node"},
        )
        is True
    )

    # 2. Group-writable with root/wheel (gid 0) -> ALLOWED.
    root_gw = dict(base_dirs)
    root_gw["/opt/homebrew/Cellar"] = _fake_stat(stat.S_IFDIR | 0o775, uid=0, gid=0)
    assert run_trust("/opt/homebrew/Cellar/node/26.15.1/bin/node", stats=root_gw) is True

    # 3. Group-writable with non-admin/non-root group (staff gid 20) -> REJECTED.
    staff_gw = dict(base_dirs)
    staff_gw["/opt/homebrew/Cellar"] = _fake_stat(stat.S_IFDIR | 0o775, uid=euid, gid=staff_gid)
    assert run_trust("/opt/homebrew/Cellar/node/26.15.1/bin/node", stats=staff_gw) is False

    # 4. World-writable ancestor directory -> REJECTED.
    world_w = dict(base_dirs)
    world_w["/opt/homebrew/Cellar"] = _fake_stat(stat.S_IFDIR | 0o777, uid=euid, gid=admin_gid)
    assert run_trust("/opt/homebrew/Cellar/node/26.15.1/bin/node", stats=world_w) is False

    # 5. World-writable binary -> REJECTED.
    world_bin = dict(base_dirs)
    world_bin["/opt/homebrew/Cellar/node/26.15.1/bin/node"] = _fake_stat(
        stat.S_IFREG | 0o757, uid=euid, gid=admin_gid
    )
    assert run_trust("/opt/homebrew/Cellar/node/26.15.1/bin/node", stats=world_bin) is False

    # 6. Ancestor or binary owned by another user (uid 999) -> REJECTED.
    other_uid = dict(base_dirs)
    other_uid["/opt/homebrew/Cellar/node"] = _fake_stat(stat.S_IFDIR | 0o755, uid=999, gid=0)
    assert run_trust("/opt/homebrew/Cellar/node/26.15.1/bin/node", stats=other_uid) is False

    # 7. Non-executable binary -> REJECTED.
    non_exec = dict(base_dirs)
    non_exec["/opt/homebrew/Cellar/node/26.15.1/bin/node"] = _fake_stat(
        stat.S_IFREG | 0o644, uid=euid, gid=admin_gid
    )
    assert run_trust("/opt/homebrew/Cellar/node/26.15.1/bin/node", stats=non_exec) is False

    # 8. Relative path -> REJECTED.
    assert run_trust("opt/homebrew/bin/node", stats=base_dirs) is False

    # 9. Inside temp dir (or symlink to temp dir) -> REJECTED.
    tmp_stats = {
        "/": _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0),
        "/private": _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0),
        "/private/tmp": _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0),
        "/private/tmp/node": _fake_stat(stat.S_IFREG | 0o755, uid=euid, gid=0),
    }
    assert run_trust("/private/tmp/node", stats=tmp_stats) is False
    assert (
        run_trust(
            "/opt/homebrew/bin/node",
            stats={**base_dirs, **tmp_stats},
            lstats=symlink_lstats,
            realpaths={"/opt/homebrew/bin/node": "/private/tmp/node"},
        )
        is False
    )

    # 10. Inside CWD -> REJECTED; daemon CWD="/" -> ALLOWED.
    assert (
        run_trust(
            "/opt/homebrew/Cellar/node/26.15.1/bin/node",
            stats=base_dirs,
            cwd="/opt/homebrew/Cellar",
        )
        is False
    )
    assert (
        run_trust(
            "/opt/homebrew/Cellar/node/26.15.1/bin/node",
            stats=base_dirs,
            cwd="/",
        )
        is True
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX filesystem permissions test")
def test_is_trusted_node_path_real_posix_tmp_rejected(tmp_path: Path) -> None:
    fake_node = tmp_path / "node"
    fake_node.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(fake_node, 0o755)
    # tmp_path lives in the OS temp directory and must be rejected by default.
    assert is_trusted_node_path(fake_node) is False


def test_is_trusted_node_path_windows_rules() -> None:
    win_env = {
        "ProgramFiles": r"C:\Program Files",
        "ProgramFiles(x86)": r"C:\Program Files (x86)",
        "SystemRoot": r"C:\Windows",
        "USERPROFILE": r"C:\Users\dev",
        "LOCALAPPDATA": r"C:\Users\dev\AppData\Local",
        "TEMP": r"C:\Users\dev\AppData\Local\Temp",
    }

    def check_win(path: str, *, cwd: str = r"C:\work\project", is_reg: bool = True) -> bool:
        mode = (stat.S_IFREG if is_reg else stat.S_IFDIR) | 0o755
        return is_trusted_node_path(
            path,
            platform="win32",
            env=win_env,
            cwd=cwd,
            stat_fn=lambda _p: _fake_stat(mode),
            realpath_fn=lambda p: p,
            access_fn=lambda _p, _m: True,
        )

    assert check_win(r"C:\Program Files\nodejs\node.exe") is True
    assert check_win(r"C:\Program Files (x86)\nodejs\node.exe") is True
    assert check_win(r"C:\Windows\System32\node.exe") is True
    assert check_win(r"C:\Users\dev\AppData\Local\Programs\nodejs\node.exe") is True
    assert check_win(r"C:\Program Files\nodejs\node.exe", cwd="C:\\") is True

    # Untrusted roots, prefix-confusion tricks, temp dirs, UNC, CWD, relative paths.
    assert check_win(r"C:\Tools\nodejs\node.exe") is False
    assert check_win(r"D:\nodejs\node.exe") is False
    assert check_win(r"C:\Program Files Evil\nodejs\node.exe") is False
    assert check_win(r"C:\Users\dev\AppData\Local\Temp\node.exe") is False
    assert check_win(r"\\attacker\share\node.exe") is False
    assert check_win(r"C:\work\project\node.exe") is False
    assert check_win(r"nodejs\node.exe") is False
    assert check_win(r"\Program Files\nodejs\node.exe") is False
    assert check_win(r"C:\Program Files\nodejs\node.exe", is_reg=False) is False


def test_discover_node_candidates_respects_allow_path(tmp_path: Path) -> None:
    custom_bin = tmp_path / "custom-path-bin"
    env = {"PATH": str(custom_bin)}

    service_candidates = discover_node_candidates(
        allow_path=False,
        platform="linux",
        env=env,
        home=tmp_path / "home",
    )
    assert (custom_bin / "node") not in service_candidates

    interactive_candidates = discover_node_candidates(
        allow_path=True,
        platform="linux",
        env=env,
        home=tmp_path / "home",
    )
    assert (custom_bin / "node") in interactive_candidates


def test_probe_node_executable_enforces_pre_and_post_trust_and_min_major(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        called.append(cmd)
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 5.0
        assert "NODE_OPTIONS" not in kwargs["env"]
        assert cmd[1:] == ["-p", "JSON.stringify({v:process.version,e:process.execPath})"]
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"v": "v24.3.0", "e": "/trusted/bin/node"}) + "\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    # 1. Untrusted candidate must NEVER be executed.
    assert probe_node_executable("/untrusted/node", trust_checker=lambda _p: False) is None
    assert called == []

    # 2. Trusted candidate with trusted execPath -> accepted.
    res = probe_node_executable(
        "/trusted/bin/node",
        trust_checker=lambda p: str(p).startswith("/trusted/"),
    )
    assert res is not None
    assert res.version == (24, 3, 0)
    assert res.version_str == "24.3.0"
    assert len(called) == 1

    # 3. Shim in trusted dir whose reported execPath is untrusted -> rejected!
    def shim_run(cmd, **_kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"v": "v24.3.0", "e": "/tmp/evil-node"}),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", shim_run)
    assert (
        probe_node_executable(
            "/trusted/bin/node",
            trust_checker=lambda p: str(p).startswith("/trusted/"),
        )
        is None
    )

    # 4. Node 20 (EOL) -> rejected!
    def node20_run(cmd, **_kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"v": "v20.19.0", "e": "/trusted/bin/node"}),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", node20_run)
    assert (
        probe_node_executable(
            "/trusted/bin/node",
            trust_checker=lambda _p: True,
        )
        is None
    )

    # 5. Timeout -> rejected cleanly.
    def timeout_run(cmd, **_kwargs):
        raise subprocess.TimeoutExpired(cmd, timeout=5.0)

    monkeypatch.setattr(subprocess, "run", timeout_run)
    assert probe_node_executable("/trusted/bin/node", trust_checker=lambda _p: True) is None


@pytest.mark.skipif(os.name != "posix", reason="Shebang executable probe test")
def test_probe_node_executable_real_subprocess(tmp_path: Path) -> None:
    fake_node = tmp_path / "node"
    fake_node.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import json
            import sys
            print(json.dumps({{"v": "v26.15.1", "e": {str(fake_node)!r}}}))
            """
        ),
        encoding="utf-8",
    )
    os.chmod(fake_node, 0o755)

    res = probe_node_executable(
        fake_node,
        trust_checker=lambda p: Path(os.path.realpath(str(p))) == fake_node.resolve(),
    )
    assert res is not None
    assert res.version == (26, 15, 1)
    assert res.version_str == "26.15.1"
    assert res.path == fake_node.resolve()


def test_find_trusted_host_node_selects_highest_compliant_and_dedupes(tmp_path: Path) -> None:
    n20 = tmp_path / "node20"
    n22 = tmp_path / "node22"
    n26 = tmp_path / "node26"
    n26_link = tmp_path / "node26_link"
    n99_untrusted = tmp_path / "untrusted" / "node99"
    n99_untrusted.parent.mkdir()
    for p in (n20, n22, n26, n99_untrusted):
        p.write_text("", encoding="utf-8")
    if os.name == "posix":
        os.symlink(n26, n26_link)
        candidates = [n20, n22, n26, n26_link, n99_untrusted]
    else:
        candidates = [n20, n22, n26, n99_untrusted]

    probed: list[Path] = []
    versions = {
        n20.resolve(): (20, 18, 1),
        n22.resolve(): (22, 14, 0),
        n26.resolve(): (26, 15, 1),
        n99_untrusted.resolve(): (99, 0, 0),
    }

    def fake_probe(path: Path) -> NodeProbeResult | None:
        probed.append(path)
        ver = versions[path.resolve()]
        return NodeProbeResult(path=path.resolve(), version=ver, version_str=format_node_version(ver))

    best = find_trusted_host_node(
        candidate_paths=candidates,
        trust_checker=lambda p: "untrusted" not in str(p),
        probe_fn=fake_probe,
    )
    assert best is not None
    assert best.version == (26, 15, 1)
    assert best.path == n26.resolve()
    # Untrusted candidate was never probed; symlink alias was deduplicated.
    assert len(probed) == 3


def test_resolve_node_executable_behavior(tmp_path: Path) -> None:
    # 1. Bare commands and non-Node paths pass through untouched without probing.
    for cmd in ("node", "npx", "workiq", "/usr/bin/npx", sys.executable):
        sel = resolve_node_executable(
            cmd,
            probe_fn=lambda _p: pytest.fail("Should not probe for non-explicit-node commands"),
        )
        assert sel.source == "passthrough"
        assert sel.path == cmd
        assert sel.fallback is False

    # 2. Existing executable explicit Node path -> source="configured", no host probe.
    existing_node = tmp_path / "node"
    existing_node.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(existing_node, 0o755)
    sel_cfg = resolve_node_executable(
        str(existing_node),
        probe_fn=lambda _p: pytest.fail("Should not probe host when configured node exists"),
    )
    assert sel_cfg.source == "configured"
    assert sel_cfg.path == str(existing_node)
    assert sel_cfg.fallback is False

    # 3. Present but non-executable directory named "node" -> fails closed with node_broken.
    dir_node = tmp_path / "secret-dir" / "node"
    dir_node.mkdir(parents=True)
    with pytest.raises(NodeRuntimeError) as broken_exc:
        resolve_node_executable(
            str(dir_node),
            candidate_paths=[existing_node],
            trust_checker=lambda _p: True,
            probe_fn=lambda _p: pytest.fail("Broken configured node must not fall back to host"),
        )
    assert broken_exc.value.code == "node_broken"
    assert "secret-dir" not in broken_exc.value.message
    assert "secret-dir" not in broken_exc.value.remedy

    # 4. POSIX: non-executable regular file & dangling symlink -> fail closed with node_broken.
    if os.name == "posix":
        non_exec_node = tmp_path / "nonexec-dir" / "node"
        non_exec_node.parent.mkdir()
        non_exec_node.write_text("not executable", encoding="utf-8")
        os.chmod(non_exec_node, 0o644)
        with pytest.raises(NodeRuntimeError) as non_exec_err:
            resolve_node_executable(str(non_exec_node), candidate_paths=[])
        assert non_exec_err.value.code == "node_broken"
        assert "nonexec-dir" not in non_exec_err.value.message

        dangling = tmp_path / "dangling-dir" / "node"
        dangling.parent.mkdir()
        os.symlink(tmp_path / "does-not-exist", dangling)
        with pytest.raises(NodeRuntimeError) as dangling_err:
            resolve_node_executable(str(dangling), candidate_paths=[])
        assert dangling_err.value.code == "node_broken"
        assert "dangling-dir" not in dangling_err.value.message

    # 5. Missing explicit Node path -> recovers via trusted host Node.
    missing_node = tmp_path / "old-cellar" / "node"
    host_node = tmp_path / "host-node"
    host_node.write_text("", encoding="utf-8")
    sel_fb = resolve_node_executable(
        str(missing_node),
        allow_path=False,
        candidate_paths=[host_node],
        trust_checker=lambda _p: True,
        probe_fn=lambda p: NodeProbeResult(path=p.resolve(), version=(26, 15, 1), version_str="26.15.1"),
    )
    assert sel_fb.source == "host_fallback"
    assert sel_fb.path == str(host_node.resolve())
    assert sel_fb.version == "26.15.1"
    assert sel_fb.fallback is True

    # 6. Missing explicit Node path with NO trusted host Node -> node_missing (path-free!).
    with pytest.raises(NodeRuntimeError) as missing_exc:
        resolve_node_executable(
            str(missing_node),
            allow_path=False,
            candidate_paths=[],
        )
    assert missing_exc.value.code == "node_missing"
    assert "old-cellar" not in missing_exc.value.message
    assert "old-cellar" not in missing_exc.value.remedy
    assert str(tmp_path) not in missing_exc.value.message
    assert str(tmp_path) not in missing_exc.value.remedy
