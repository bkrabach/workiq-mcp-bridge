"""Trusted Node.js runtime discovery and fallback resolution (stdlib-only).

Shared runtime contract for background services:
- Requires Node.js >= 22 (Node 20 is EOL) matching strict ASCII
  ``^v(?:0|[1-9][0-9]{0,8})\\.(?:0|[1-9][0-9]{0,8})\\.(?:0|[1-9][0-9]{0,8})$``.
- Enforces a pre-execution trust predicate before spawning any probe subprocess.
- Service profile (``allow_path=False``) scans trusted fixed OS/package-manager roots only.
- Triggers fallback ONLY when the configured command is an explicit path to ``node`` or
  ``node.exe`` that is genuinely absent (neither file nor symlink).
- Never embeds local filesystem paths in ``NodeRuntimeError`` messages or remedies.
"""

from __future__ import annotations

import json
import ntpath
import os
import posixpath
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Literal

try:
    import grp
except ImportError:  # pragma: no cover - Windows
    grp = None  # type: ignore[assignment]

MIN_NODE_MAJOR = 22
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0

_NODE_VERSION_RE = re.compile(
    r"\Av(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)
_PROBE_SCRIPT = "JSON.stringify({v:process.version,e:process.execPath})"

NodeSource = Literal["passthrough", "configured", "host_fallback"]
NodeErrorCode = Literal["node_missing", "node_broken"]


class NodeRuntimeError(RuntimeError):
    """Structured, path-free error raised when a configured Node runtime cannot run."""

    def __init__(self, code: NodeErrorCode, message: str, *, remedy: str) -> None:
        super().__init__(message)
        self.code: NodeErrorCode = code
        self.message = message
        self.remedy = remedy


@dataclass(frozen=True)
class NodeProbeResult:
    """Verified metadata returned by probing a trusted Node.js executable."""

    path: Path
    version: tuple[int, int, int]
    version_str: str


@dataclass(frozen=True)
class NodeSelection:
    """Result of resolving a configured upstream command."""

    source: NodeSource
    path: str
    version: str | None = None
    fallback: bool = False


def parse_node_version(raw: str) -> tuple[int, int, int] | None:
    """Parse strict ASCII ``vMAJOR.MINOR.PATCH`` Node version strings."""
    if not isinstance(raw, str):
        return None
    match = _NODE_VERSION_RE.fullmatch(raw)
    if not match:
        return None
    try:
        return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return None


def format_node_version(version: tuple[int, int, int]) -> str:
    """Format a parsed Node version tuple as ``MAJOR.MINOR.PATCH``."""
    return f"{version[0]}.{version[1]}.{version[2]}"


def is_explicit_node_path(command: str, *, platform: str | None = None) -> bool:
    """Return True iff ``command`` is an explicit path to a platform Node executable."""
    if not command or "\x00" in command:
        return False
    target_platform = platform or sys.platform
    if target_platform == "win32":
        if "/" not in command and "\\" not in command:
            return False
        basename = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return basename in ("node", "node.exe")
    if "/" not in command:
        return False
    basename = command.rsplit("/", 1)[-1]
    if target_platform == "darwin":
        return basename.lower() == "node"
    return basename == "node"


def _env_get_ci(env: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in env.items():
        if key.lower() == target and value:
            return value
    return None


def _default_allowed_group_write_gids() -> frozenset[int]:
    gids = {0}
    if grp is not None:
        try:
            gids.add(grp.getgrnam("admin").gr_gid)
        except KeyError:
            pass
    return frozenset(gids)


def _parts_within(
    candidate_parts: tuple[str, ...],
    root_parts: tuple[str, ...],
    *,
    case_insensitive: bool,
) -> bool:
    if not root_parts or len(candidate_parts) < len(root_parts):
        return False
    if case_insensitive:
        return tuple(p.lower() for p in candidate_parts[: len(root_parts)]) == tuple(
            p.lower() for p in root_parts
        )
    return candidate_parts[: len(root_parts)] == root_parts


def _any_within(
    paths: Sequence[PurePosixPath | PureWindowsPath],
    roots: Sequence[PurePosixPath | PureWindowsPath],
    *,
    case_insensitive: bool,
) -> bool:
    return any(
        _parts_within(p.parts, r.parts, case_insensitive=case_insensitive)
        for p in paths
        for r in roots
    )


def _safe_getcwd(cwd: str | os.PathLike[str] | None) -> str | None:
    if cwd is not None:
        return os.fspath(cwd)
    try:
        return os.getcwd()
    except OSError:
        return None


def _safe_realpath(path: str, realpath_fn: Callable[[str], str]) -> str | None:
    try:
        return realpath_fn(path)
    except OSError:
        return None


def _posix_forbidden_roots(
    env: Mapping[str, str],
    cwd: str | os.PathLike[str] | None,
    temp_dirs: Sequence[str | os.PathLike[str]] | None,
    realpath_fn: Callable[[str], str],
) -> tuple[PurePosixPath, ...]:
    raw_dirs: list[str] = []
    if temp_dirs is not None:
        raw_dirs.extend(os.fspath(d) for d in temp_dirs if os.fspath(d))
    else:
        raw_dirs.extend(("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/dev/shm"))
        raw_dirs.extend(v for k in ("TMPDIR", "TEMP", "TMP") if (v := env.get(k)))
        try:
            raw_dirs.append(tempfile.gettempdir())
        except OSError:
            pass

    cwd_str = _safe_getcwd(cwd)
    if cwd_str:
        raw_dirs.append(cwd_str)

    roots: list[PurePosixPath] = []
    seen: set[str] = set()
    for raw in raw_dirs:
        if not raw or not raw.startswith("/"):
            continue
        real = _safe_realpath(raw, realpath_fn)
        candidates = (
            posixpath.normpath(raw),
            posixpath.normpath(real) if real and real.startswith("/") else None,
        )
        for candidate in candidates:
            if candidate and candidate.startswith("/") and candidate != "/" and candidate not in seen:
                seen.add(candidate)
                roots.append(PurePosixPath(candidate))
    return tuple(roots)


def _windows_forbidden_roots(
    env: Mapping[str, str],
    cwd: str | os.PathLike[str] | None,
    temp_dirs: Sequence[str | os.PathLike[str]] | None,
) -> tuple[PureWindowsPath, ...]:
    raw_dirs: list[str] = []
    if temp_dirs is not None:
        raw_dirs.extend(os.fspath(d) for d in temp_dirs if os.fspath(d))
    else:
        raw_dirs.extend(v for k in ("TEMP", "TMP", "TMPDIR") if (v := _env_get_ci(env, k)))
        if local_app := _env_get_ci(env, "LOCALAPPDATA"):
            raw_dirs.append(ntpath.normpath(str(PureWindowsPath(local_app) / "Temp")))
        if user_prof := _env_get_ci(env, "USERPROFILE"):
            raw_dirs.append(
                ntpath.normpath(str(PureWindowsPath(user_prof) / "AppData" / "Local" / "Temp"))
            )
        for sys_var in ("SystemRoot", "WINDIR"):
            if sys_root := _env_get_ci(env, sys_var):
                raw_dirs.append(ntpath.normpath(str(PureWindowsPath(sys_root) / "Temp")))
        if sys.platform == "win32":
            try:
                raw_dirs.append(tempfile.gettempdir())
            except OSError:
                pass

    if cwd_str := _safe_getcwd(cwd):
        raw_dirs.append(cwd_str)

    roots: list[PureWindowsPath] = []
    seen: set[str] = set()
    for raw in raw_dirs:
        wp = PureWindowsPath(ntpath.normpath(raw))
        if wp.is_absolute() and len(wp.parts) > 1 and str(wp).lower() not in seen:
            seen.add(str(wp).lower())
            roots.append(wp)
    return tuple(roots)


def _is_posix_mode_trusted(
    st: os.stat_result,
    *,
    expect_file: bool,
    allowed_uids: frozenset[int],
    allowed_gids: frozenset[int],
) -> bool:
    if expect_file:
        if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
            return False
    elif not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid not in allowed_uids or (st.st_mode & stat.S_IWOTH):
        return False
    return not ((st.st_mode & stat.S_IWGRP) and (st.st_gid not in allowed_gids))


def _check_posix_chain(
    start_path: PurePosixPath,
    *,
    expect_file: bool,
    allowed_uids: frozenset[int],
    allowed_gids: frozenset[int],
    stat_fn: Callable[[os.PathLike[str] | str], os.stat_result],
) -> bool:
    current = start_path
    first = True
    while True:
        try:
            st = stat_fn(str(current))
        except OSError:
            return False
        if not _is_posix_mode_trusted(
            st,
            expect_file=first and expect_file,
            allowed_uids=allowed_uids,
            allowed_gids=allowed_gids,
        ):
            return False
        first = False
        if current.parent == current:
            return True
        current = current.parent


def _check_posix_ancestors(
    start_dir: PurePosixPath,
    *,
    allowed_uids: frozenset[int],
    allowed_gids: frozenset[int],
    stat_fn: Callable[[os.PathLike[str] | str], os.stat_result],
    lstat_fn: Callable[[os.PathLike[str] | str], os.stat_result],
) -> bool:
    """Verify every ancestor directory of a given path (including symlinked dirs)."""
    current = start_dir
    while True:
        try:
            lst = lstat_fn(str(current))
        except OSError:
            return False
        if stat.S_ISLNK(lst.st_mode):
            if lst.st_uid not in allowed_uids:
                return False
            try:
                st = stat_fn(str(current))
            except OSError:
                return False
            if not _is_posix_mode_trusted(
                st,
                expect_file=False,
                allowed_uids=allowed_uids,
                allowed_gids=allowed_gids,
            ):
                return False
        elif not _is_posix_mode_trusted(
            lst,
            expect_file=False,
            allowed_uids=allowed_uids,
            allowed_gids=allowed_gids,
        ):
            return False
        if current.parent == current:
            return True
        current = current.parent


def _resolve_trusted_windows_path(
    raw_str: str,
    *,
    env: Mapping[str, str],
    cwd: str | os.PathLike[str] | None,
    temp_dirs: Sequence[str | os.PathLike[str]] | None,
    stat_fn: Callable[[os.PathLike[str] | str], os.stat_result],
    realpath_fn: Callable[[str], str],
    access_fn: Callable[[os.PathLike[str] | str, int], bool],
) -> str | None:
    if raw_str.startswith(("\\\\", "//")) or ".." in PureWindowsPath(raw_str).parts:
        return None
    raw_norm = ntpath.normpath(raw_str)
    raw_win = PureWindowsPath(raw_norm)
    if not raw_win.is_absolute() or not raw_win.drive or raw_win.drive.startswith("\\\\"):
        return None

    resolved_str = _safe_realpath(raw_norm, realpath_fn)
    if not resolved_str or resolved_str.startswith(("\\\\", "//")):
        return None
    resolved_norm = ntpath.normpath(resolved_str)
    resolved_win = PureWindowsPath(resolved_norm)
    if (
        not resolved_win.is_absolute()
        or not resolved_win.drive
        or resolved_win.drive.startswith("\\\\")
    ):
        return None

    forbidden = _windows_forbidden_roots(env, cwd, temp_dirs)
    if _any_within((raw_win, resolved_win), forbidden, case_insensitive=True):
        return None

    allowed_roots = [
        wp
        for var in ("ProgramFiles", "ProgramFiles(x86)", "USERPROFILE")
        if (val := _env_get_ci(env, var))
        and not val.startswith(("\\\\", "//"))
        and (wp := PureWindowsPath(ntpath.normpath(val))).is_absolute()
        and bool(wp.drive)
        and not wp.drive.startswith("\\\\")
    ]
    if not allowed_roots:
        return None
    if not (
        _any_within((raw_win,), allowed_roots, case_insensitive=True)
        and _any_within((resolved_win,), allowed_roots, case_insensitive=True)
    ):
        return None

    try:
        st = stat_fn(resolved_norm)
    except OSError:
        return None
    if not (stat.S_ISREG(st.st_mode) and access_fn(resolved_norm, os.X_OK)):
        return None
    return resolved_norm


def _resolve_trusted_posix_path(
    raw_str: str,
    *,
    platform: str,
    env: Mapping[str, str],
    cwd: str | os.PathLike[str] | None,
    temp_dirs: Sequence[str | os.PathLike[str]] | None,
    euid: int | None,
    allowed_group_write_gids: Collection[int] | None,
    stat_fn: Callable[[os.PathLike[str] | str], os.stat_result],
    lstat_fn: Callable[[os.PathLike[str] | str], os.stat_result],
    realpath_fn: Callable[[str], str],
    access_fn: Callable[[os.PathLike[str] | str, int], bool],
) -> str | None:
    if not raw_str.startswith("/") or ".." in PurePosixPath(raw_str).parts:
        return None
    raw_norm = posixpath.normpath(raw_str)
    if not raw_norm.startswith("/"):
        return None
    resolved_str = _safe_realpath(raw_str, realpath_fn)
    if not resolved_str or not resolved_str.startswith("/"):
        return None
    resolved_norm = posixpath.normpath(resolved_str)
    if not resolved_norm.startswith("/"):
        return None

    raw_posix = PurePosixPath(raw_norm)
    resolved_posix = PurePosixPath(resolved_norm)
    forbidden = _posix_forbidden_roots(env, cwd, temp_dirs, realpath_fn)
    if _any_within((raw_posix, resolved_posix), forbidden, case_insensitive=(platform == "darwin")):
        return None

    current_euid = euid if euid is not None else (os.geteuid() if hasattr(os, "geteuid") else 0)
    allowed_uids = frozenset({0, current_euid})
    allowed_gids = (
        frozenset(allowed_group_write_gids)
        if allowed_group_write_gids is not None
        else _default_allowed_group_write_gids()
    )

    # Always verify the given entry AND every ancestor of the original given path
    # (catches symlinked directories inside world-writable/untrusted ancestors even
    # when the final component is a regular file).
    try:
        lst = lstat_fn(raw_norm)
    except OSError:
        return None
    if stat.S_ISLNK(lst.st_mode):
        if lst.st_uid not in allowed_uids:
            return None
    elif not _is_posix_mode_trusted(
        lst,
        expect_file=True,
        allowed_uids=allowed_uids,
        allowed_gids=allowed_gids,
    ):
        return None

    if not _check_posix_ancestors(
        raw_posix.parent,
        allowed_uids=allowed_uids,
        allowed_gids=allowed_gids,
        stat_fn=stat_fn,
        lstat_fn=lstat_fn,
    ):
        return None

    if not _check_posix_chain(
        resolved_posix,
        expect_file=True,
        allowed_uids=allowed_uids,
        allowed_gids=allowed_gids,
        stat_fn=stat_fn,
    ):
        return None
    if not access_fn(resolved_norm, os.X_OK):
        return None
    return resolved_norm


def _resolve_trusted_node_path(
    path: str | os.PathLike[str],
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    temp_dirs: Sequence[str | os.PathLike[str]] | None = None,
    euid: int | None = None,
    allowed_group_write_gids: Collection[int] | None = None,
    stat_fn: Callable[[os.PathLike[str] | str], os.stat_result] | None = None,
    lstat_fn: Callable[[os.PathLike[str] | str], os.stat_result] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    access_fn: Callable[[os.PathLike[str] | str, int], bool] | None = None,
) -> str | None:
    """Validate trust and return the single resolved executable path, or None."""
    raw_str = os.fspath(path)
    if not raw_str or "\x00" in raw_str:
        return None

    target_platform = platform or sys.platform
    env_map = env if env is not None else os.environ
    resolved_stat = stat_fn or os.stat
    resolved_lstat = lstat_fn or os.lstat
    resolved_realpath = realpath_fn or os.path.realpath
    resolved_access = access_fn or os.access

    if target_platform == "win32":
        return _resolve_trusted_windows_path(
            raw_str,
            env=env_map,
            cwd=cwd,
            temp_dirs=temp_dirs,
            stat_fn=resolved_stat,
            realpath_fn=resolved_realpath,
            access_fn=resolved_access,
        )
    return _resolve_trusted_posix_path(
        raw_str,
        platform=target_platform,
        env=env_map,
        cwd=cwd,
        temp_dirs=temp_dirs,
        euid=euid,
        allowed_group_write_gids=allowed_group_write_gids,
        stat_fn=resolved_stat,
        lstat_fn=resolved_lstat,
        realpath_fn=resolved_realpath,
        access_fn=resolved_access,
    )


def is_trusted_node_path(
    path: str | os.PathLike[str],
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    temp_dirs: Sequence[str | os.PathLike[str]] | None = None,
    euid: int | None = None,
    allowed_group_write_gids: Collection[int] | None = None,
    stat_fn: Callable[[os.PathLike[str] | str], os.stat_result] | None = None,
    lstat_fn: Callable[[os.PathLike[str] | str], os.stat_result] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    access_fn: Callable[[os.PathLike[str] | str, int], bool] | None = None,
) -> bool:
    """Pre-execution trust predicate for candidate Node.js executables."""
    return (
        _resolve_trusted_node_path(
            path,
            platform=platform,
            env=env,
            cwd=cwd,
            temp_dirs=temp_dirs,
            euid=euid,
            allowed_group_write_gids=allowed_group_write_gids,
            stat_fn=stat_fn,
            lstat_fn=lstat_fn,
            realpath_fn=realpath_fn,
            access_fn=access_fn,
        )
        is not None
    )


def _glob_sorted(base: Path, pattern: str, *, limit: int = 64) -> list[Path]:
    try:
        if not base.is_dir():
            return []
        return sorted(base.glob(pattern), reverse=True)[:limit]
    except OSError:
        return []


def _darwin_candidates(home: Path) -> list[Path]:
    return [
        Path("/opt/homebrew/bin/node"),
        Path("/opt/homebrew/opt/node/bin/node"),
        *_glob_sorted(Path("/opt/homebrew/opt"), "node@*/bin/node"),
        Path("/usr/local/bin/node"),
        Path("/usr/local/opt/node/bin/node"),
        *_glob_sorted(Path("/usr/local/opt"), "node@*/bin/node"),
        Path("/opt/local/bin/node"),
        Path("/usr/bin/node"),
        *_glob_sorted(home / ".nvm/versions/node", "v*/bin/node"),
        *_glob_sorted(home / ".fnm/node-versions", "v*/installation/bin/node"),
        *_glob_sorted(home / "Library/Application Support/fnm/node-versions", "v*/installation/bin/node"),
        *_glob_sorted(home / ".volta/tools/image/node", "*/bin/node"),
        home / ".volta/bin/node",
        *_glob_sorted(home / ".asdf/installs/nodejs", "*/bin/node"),
        *_glob_sorted(home / ".local/share/mise/installs/node", "*/bin/node"),
        *_glob_sorted(home / ".nodenv/versions", "*/bin/node"),
        home / ".n/bin/node",
    ]


def _windows_candidates(env: Mapping[str, str], home: Path) -> list[Path]:
    user_profile = Path(_env_get_ci(env, "USERPROFILE") or str(home))
    paths: list[Path] = []
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if base := _env_get_ci(env, var):
            paths.append(Path(base) / "nodejs" / "node.exe")
    paths.extend(
        [
            user_profile / "AppData/Local/Programs/nodejs/node.exe",
            user_profile / "scoop/apps/nodejs/current/node.exe",
            user_profile / "scoop/apps/nodejs-lts/current/node.exe",
            user_profile / "scoop/shims/node.exe",
            *_glob_sorted(user_profile / "AppData/Roaming/fnm/node-versions", "v*/installation/node.exe"),
            *_glob_sorted(user_profile / "AppData/Local/fnm/node-versions", "v*/installation/node.exe"),
            *_glob_sorted(user_profile / "AppData/Local/Volta/tools/image/node", "*/node.exe"),
            user_profile / "AppData/Local/Volta/bin/node.exe",
            *_glob_sorted(user_profile / "AppData/Roaming/nvm", "v*/node.exe"),
            *_glob_sorted(user_profile / ".nvm/versions/node", "v*/node.exe"),
            *_glob_sorted(user_profile / "AppData/Local/mise/installs/node", "*/node.exe"),
        ]
    )
    return paths


def _linux_candidates(home: Path) -> list[Path]:
    return [
        Path("/usr/local/bin/node"),
        Path("/usr/bin/node"),
        Path("/opt/node/bin/node"),
        Path("/snap/bin/node"),
        Path("/home/linuxbrew/.linuxbrew/bin/node"),
        Path("/home/linuxbrew/.linuxbrew/opt/node/bin/node"),
        *_glob_sorted(Path("/home/linuxbrew/.linuxbrew/opt"), "node@*/bin/node"),
        *_glob_sorted(home / ".nvm/versions/node", "v*/bin/node"),
        *_glob_sorted(home / ".fnm/node-versions", "v*/installation/bin/node"),
        *_glob_sorted(home / ".local/share/fnm/node-versions", "v*/installation/bin/node"),
        *_glob_sorted(home / ".volta/tools/image/node", "*/bin/node"),
        home / ".volta/bin/node",
        *_glob_sorted(home / ".asdf/installs/nodejs", "*/bin/node"),
        *_glob_sorted(home / ".local/share/mise/installs/node", "*/bin/node"),
        *_glob_sorted(home / ".nodenv/versions", "*/bin/node"),
        home / ".local/bin/node",
    ]


def discover_node_candidates(
    *,
    allow_path: bool = False,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> list[Path]:
    """Return ordered candidate Node.js paths from trusted fixed OS/package-manager roots.

    When ``allow_path=False`` (service profile), ``PATH`` is NOT consulted.
    """
    target_platform = platform or sys.platform
    env_map = env if env is not None else os.environ
    user_home = home if home is not None else Path.home()

    if target_platform == "darwin":
        candidates = _darwin_candidates(user_home)
    elif target_platform == "win32":
        candidates = _windows_candidates(env_map, user_home)
    else:
        candidates = _linux_candidates(user_home)

    if allow_path:
        raw_path = _env_get_ci(env_map, "PATH") or ""
        path_sep = ";" if target_platform == "win32" else ":"
        exe_name = "node.exe" if target_platform == "win32" else "node"
        for entry in raw_path.split(path_sep):
            cleaned = entry.strip().strip('"')
            if cleaned:
                candidates.append(Path(cleaned) / exe_name)
    return candidates


def _neutral_probe_cwd(target_path: Path) -> str:
    if sys.platform == "win32":
        sys_root = os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT")
        if sys_root and os.path.isdir(sys_root):
            return sys_root
        return target_path.anchor if target_path.anchor and os.path.isdir(target_path.anchor) else "C:\\"
    return "/"


def _minimal_probe_env() -> dict[str, str]:
    if sys.platform == "win32":
        return {
            var: val
            for var in ("SYSTEMROOT", "WINDIR", "COMSPEC", "SYSTEMDRIVE")
            if (val := os.environ.get(var))
        }
    return {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}


def _validate_and_resolve_trusted_path(
    path: str | os.PathLike[str],
    trust_checker: Callable[[str | os.PathLike[str]], bool],
) -> str | None:
    """Trust-check and resolve once; never return an unvalidated resolved path."""
    try:
        if trust_checker is is_trusted_node_path:
            return _resolve_trusted_node_path(path)
        raw_str = os.fspath(path)
        if not raw_str or "\x00" in raw_str or not trust_checker(path):
            return None
        resolved_str = _safe_realpath(raw_str, os.path.realpath)
        if not resolved_str or not trust_checker(resolved_str):
            return None
        return resolved_str
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return None


def _parse_probe_payload(
    stdout: str | bytes,
    *,
    min_major: int,
    trust_checker: Callable[[str | os.PathLike[str]], bool],
) -> NodeProbeResult | None:
    if isinstance(stdout, bytes):
        text = stdout.decode("utf-8", errors="replace")
    elif isinstance(stdout, str):
        text = stdout
    else:
        return None

    try:
        payload = json.loads(text.strip())
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None

    raw_version = payload.get("v")
    raw_exec_path = payload.get("e")
    if (
        not isinstance(raw_version, str)
        or not isinstance(raw_exec_path, str)
        or not raw_exec_path.strip()
    ):
        return None

    parsed = parse_node_version(raw_version)
    if parsed is None or parsed[0] < min_major:
        return None

    resolved_exec = _validate_and_resolve_trusted_path(raw_exec_path, trust_checker)
    if not resolved_exec:
        return None
    return NodeProbeResult(
        path=Path(resolved_exec),
        version=parsed,
        version_str=format_node_version(parsed),
    )


def probe_node_executable(
    path: str | os.PathLike[str],
    *,
    min_major: int = MIN_NODE_MAJOR,
    timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
    trust_checker: Callable[[str | os.PathLike[str]], bool] = is_trusted_node_path,
) -> NodeProbeResult | None:
    """Safely probe a candidate Node.js binary after pre-execution trust verification."""
    resolved_str = _validate_and_resolve_trusted_path(path, trust_checker)
    if not resolved_str:
        return None
    resolved = Path(resolved_str)

    run_kwargs: dict[str, object] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": False,
        "timeout": timeout,
        "cwd": _neutral_probe_cwd(resolved),
        "env": _minimal_probe_env(),
    }
    if sys.platform == "win32" and (flags := getattr(subprocess, "CREATE_NO_WINDOW", 0)):
        run_kwargs["creationflags"] = flags

    try:
        proc = subprocess.run(
            [str(resolved), "-p", _PROBE_SCRIPT],
            check=False,
            **run_kwargs,  # type: ignore[arg-type]
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, ValueError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return _parse_probe_payload(proc.stdout, min_major=min_major, trust_checker=trust_checker)


def _dedupe_trusted_candidates(
    candidates: Sequence[Path],
    trust_checker: Callable[[str | os.PathLike[str]], bool],
) -> list[Path]:
    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        resolved = _validate_and_resolve_trusted_path(candidate, trust_checker)
        if not resolved:
            continue
        key = resolved.lower() if sys.platform in ("win32", "darwin") else resolved
        if key not in seen:
            seen.add(key)
            unique.append(Path(resolved))
    return unique


def find_trusted_host_node(
    *,
    allow_path: bool = False,
    min_major: int = MIN_NODE_MAJOR,
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
    candidate_paths: Sequence[str | os.PathLike[str]] | None = None,
    trust_checker: Callable[[str | os.PathLike[str]], bool] = is_trusted_node_path,
    probe_fn: Callable[..., NodeProbeResult | None] | None = None,
) -> NodeProbeResult | None:
    """Find the highest-version compliant trusted Node.js runtime on the host."""
    raw_candidates = (
        [Path(p) for p in candidate_paths]
        if candidate_paths is not None
        else discover_node_candidates(allow_path=allow_path)
    )
    candidates = _dedupe_trusted_candidates(raw_candidates, trust_checker)

    valid: list[NodeProbeResult] = []
    for candidate in candidates:
        try:
            result = (
                probe_fn(candidate)
                if probe_fn is not None
                else probe_node_executable(
                    candidate,
                    min_major=min_major,
                    timeout=probe_timeout,
                    trust_checker=trust_checker,
                )
            )
            if (
                result is not None
                and result.version[0] >= min_major
                and trust_checker(result.path)
            ):
                valid.append(result)
        except (OSError, subprocess.SubprocessError, ValueError, TypeError):
            continue

    return max(valid, key=lambda item: item.version) if valid else None


def _is_present_executable(path: Path) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if os.name == "posix" and not (st.st_mode & 0o111):
        return False
    return os.access(path, os.X_OK)


def resolve_node_executable(
    configured_command: str,
    *,
    allow_path: bool = False,
    min_major: int = MIN_NODE_MAJOR,
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
    candidate_paths: Sequence[str | os.PathLike[str]] | None = None,
    trust_checker: Callable[[str | os.PathLike[str]], bool] = is_trusted_node_path,
    probe_fn: Callable[..., NodeProbeResult | None] | None = None,
) -> NodeSelection:
    """Resolve an upstream command, falling back only for missing explicit Node paths."""
    if not is_explicit_node_path(configured_command):
        return NodeSelection(source="passthrough", path=configured_command)

    configured_path = Path(configured_command)
    try:
        os.lstat(configured_path)
        entry_present = True
    except (FileNotFoundError, NotADirectoryError):
        entry_present = False
    except OSError as exc:
        raise NodeRuntimeError(
            "node_broken",
            "Configured Node.js executable is inaccessible.",
            remedy=(
                f"Repair permissions on the configured Node.js runtime or configure "
                f"a working Node.js {min_major}+ executable."
            ),
        ) from exc

    if entry_present:
        if _is_present_executable(configured_path):
            return NodeSelection(source="configured", path=configured_command)
        raise NodeRuntimeError(
            "node_broken",
            "Configured Node.js executable is present but not executable (or is a broken symlink).",
            remedy=(
                f"Repair permissions or reinstall the configured Node.js runtime, or "
                f"update the bridge command to a working Node.js {min_major}+ executable."
            ),
        )

    host_node = find_trusted_host_node(
        allow_path=allow_path,
        min_major=min_major,
        probe_timeout=probe_timeout,
        candidate_paths=candidate_paths,
        trust_checker=trust_checker,
        probe_fn=probe_fn,
    )
    if host_node is not None:
        return NodeSelection(
            source="host_fallback",
            path=str(host_node.path),
            version=host_node.version_str,
            fallback=True,
        )

    raise NodeRuntimeError(
        "node_missing",
        (
            f"Configured Node.js executable is missing and no trusted "
            f"Node.js >={min_major} host runtime was found."
        ),
        remedy=(
            f"Install Node.js {min_major} LTS or newer (for example via Homebrew, "
            "winget, or https://nodejs.org/), or update the configured bridge command."
        ),
    )
