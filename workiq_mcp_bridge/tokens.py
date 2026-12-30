"""Bearer token file management and tool-scoped token policy loading."""

from __future__ import annotations

import json
import logging
import os
import secrets
import stat
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("workiq_mcp_bridge")

TOKENS_ENV_VAR = "WORKIQ_BRIDGE_TOKENS"
TOKENS_FILE_ENV_VAR = "WORKIQ_BRIDGE_TOKENS_FILE"

READ_ONLY_TOOLS_PRESET: frozenset[str] = frozenset(
    {
        "discover",
        "fetch",
        "fetch_blob",
        "get_schema",
        "list_agents",
        "retrieve",
        "search_paths",
    }
)
_PRESET_TOOLS: Mapping[str, frozenset[str]] = {
    "read-only": READ_ONLY_TOOLS_PRESET,
    "readonly": READ_ONLY_TOOLS_PRESET,
    "read_only": READ_ONLY_TOOLS_PRESET,
}
_UNRESTRICTED_KEYWORDS: frozenset[str] = frozenset({"*", "all", "full"})


@dataclass(frozen=True)
class TokenSpec:
    """Authenticated bearer token identity and optional tool allowlist."""

    name: str
    token: str = field(repr=False)
    allow_tools: frozenset[str] | None = None
    source_env: str | None = field(default=None, repr=False, compare=False)

    @property
    def is_scoped(self) -> bool:
        return self.allow_tools is not None

    def allows_tool(self, tool_name: str) -> bool:
        if self.allow_tools is None:
            return True
        return tool_name in self.allow_tools

    @property
    def scope_summary(self) -> str:
        if self.allow_tools is None:
            return "all"
        if self.allow_tools == READ_ONLY_TOOLS_PRESET:
            return f"read-only({len(self.allow_tools)} tools)"
        return f"scoped({len(self.allow_tools)} tools)"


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
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            logger.warning(
                "Token file %s has overly permissive mode %04o; restrict permissions with `chmod 600`",
                path,
                mode,
            )
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"Token file is empty: {path}")
    return token


def _expand_allow_tools_items(items: Sequence[str]) -> frozenset[str] | None:
    if not items:
        return frozenset()
    if len(items) == 1 and items[0].lower() in _UNRESTRICTED_KEYWORDS:
        return None
    expanded: set[str] = set()
    for item in items:
        lower = item.lower()
        if lower in _UNRESTRICTED_KEYWORDS:
            raise ValueError(f"allow_tools cannot mix '{item}' with specific tool names")
        if lower in _PRESET_TOOLS:
            expanded.update(_PRESET_TOOLS[lower])
        else:
            expanded.add(item)
    return frozenset(expanded)


def _parse_allow_tools_str(raw: str) -> frozenset[str] | None:
    stripped = raw.strip()
    parts = [part.strip() for part in stripped.split(",") if part.strip()]
    return _expand_allow_tools_items(parts)


def _parse_allow_tools_seq(raw: Sequence[str]) -> frozenset[str] | None:
    items: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("allow_tools entries must be non-empty strings")
        items.append(entry.strip())
    return _expand_allow_tools_items(items)


def _resolve_preset(preset: str) -> tuple[bool, frozenset[str] | None]:
    if not isinstance(preset, str) or not preset.strip():
        raise ValueError("Token preset must be a non-empty string")
    key = preset.strip().lower()
    if key in _UNRESTRICTED_KEYWORDS:
        return True, None
    if key in _PRESET_TOOLS:
        return False, _PRESET_TOOLS[key]
    known = ", ".join(sorted((*_PRESET_TOOLS.keys(), "all", "full")))
    raise ValueError(f"Unknown token preset '{preset}' (supported: {known})")


def resolve_allow_tools(
    *,
    allow_tools: str | Sequence[str] | None = None,
    preset: str | None = None,
) -> frozenset[str] | None:
    """Resolve ``preset`` and/or ``allow_tools`` into an allowed tool set (or None for all)."""
    if preset is None and allow_tools is None:
        raise ValueError("Scoped token must specify 'allow_tools' or 'preset'")

    preset_unrestricted, preset_set = (
        _resolve_preset(preset) if preset is not None else (False, None)
    )
    if allow_tools is None:
        return None if preset_unrestricted else preset_set

    if isinstance(allow_tools, str):
        explicit_set = _parse_allow_tools_str(allow_tools)
    elif isinstance(allow_tools, (list, tuple, set, frozenset)):
        explicit_set = _parse_allow_tools_seq(list(allow_tools))
    else:
        raise TypeError("allow_tools must be a list of tool names, preset string, or '*'")

    if preset_unrestricted and explicit_set is not None:
        raise ValueError(
            f"Ambiguous token scope: unrestricted preset '{preset}' combined with allow_tools list"
        )
    if preset_set is not None and explicit_set is None:
        raise ValueError(
            f"Ambiguous token scope: preset '{preset}' combined with unrestricted allow_tools"
        )
    if explicit_set is None:
        return None
    return (preset_set | explicit_set) if preset_set is not None else explicit_set


def _resolve_secret_value(
    name: str,
    entry: Mapping[str, Any],
    *,
    base_dir: Path | None,
) -> tuple[str, str | None]:
    sources = [k for k in ("token", "token_file", "token_env") if entry.get(k) is not None]
    if len(sources) != 1:
        raise ValueError(
            f"Token '{name}' must specify exactly one of 'token', 'token_file', or 'token_env'"
        )
    source = sources[0]
    raw = entry[source]
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Token '{name}' field '{source}' must be a non-empty string")
    value = raw.strip()

    if source == "token":
        return value, None
    if source == "token_file":
        candidate = Path(value).expanduser()
        if not candidate.is_absolute() and base_dir is not None:
            candidate = base_dir / candidate
        return load_token_file(candidate), None

    env_val = os.environ.get(value, "").strip()
    if not env_val:
        raise ValueError(
            f"Token '{name}' environment variable '{value}' is not set or empty"
        )
    return env_val, value


def _parse_single_token_entry(
    name: str,
    entry: Any,
    *,
    base_dir: Path | None,
) -> TokenSpec:
    clean_name = name.strip() if isinstance(name, str) else ""
    if not clean_name:
        raise ValueError("Token entry must have a non-empty name")
    if not isinstance(entry, Mapping):
        raise TypeError(f"Token '{clean_name}' definition must be a mapping")

    secret, source_env = _resolve_secret_value(clean_name, entry, base_dir=base_dir)
    allow_tools = resolve_allow_tools(
        allow_tools=entry.get("allow_tools"),
        preset=entry.get("preset"),
    )
    return TokenSpec(
        name=clean_name,
        token=secret,
        allow_tools=allow_tools,
        source_env=source_env,
    )


def _config_has_inline_secrets(data: Any) -> bool:
    raw_tokens = data.get("tokens") if isinstance(data, Mapping) and "tokens" in data else data
    if isinstance(raw_tokens, Mapping):
        entries = raw_tokens.values()
    elif isinstance(raw_tokens, list):
        entries = raw_tokens
    else:
        return False
    return any(isinstance(entry, Mapping) and entry.get("token") is not None for entry in entries)


def parse_tokens_config(
    data: Any,
    *,
    base_dir: Path | None = None,
) -> list[TokenSpec]:
    """Parse TOML/JSON token configuration into validated ``TokenSpec`` entries."""
    raw_tokens = data.get("tokens") if isinstance(data, Mapping) and "tokens" in data else data
    specs: list[TokenSpec] = []

    if isinstance(raw_tokens, Mapping):
        for name, entry in raw_tokens.items():
            specs.append(_parse_single_token_entry(str(name), entry, base_dir=base_dir))
    elif isinstance(raw_tokens, list):
        for idx, entry in enumerate(raw_tokens):
            if not isinstance(entry, Mapping):
                raise TypeError(f"Token entry at index {idx} must be a mapping")
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"Token entry at index {idx} must specify a non-empty 'name'")
            specs.append(_parse_single_token_entry(name, entry, base_dir=base_dir))
    else:
        raise TypeError("Tokens configuration must contain a 'tokens' mapping or list")

    return list(validate_token_specs(specs))


def load_tokens_config(config_path: Path) -> list[TokenSpec]:
    """Load named/scoped bearer tokens from a TOML or JSON file without logging secrets."""
    path = Path(config_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Tokens config file not found: {path}")

    raw_text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"Invalid TOML in tokens config {path}: {exc}") from exc
    elif suffix == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in tokens config {path}: {exc}") from exc
    else:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            try:
                data = tomllib.loads(raw_text)
            except tomllib.TOMLDecodeError as exc:
                raise ValueError(
                    f"Tokens config {path} must be valid JSON or TOML: {exc}"
                ) from exc

    if os.name == "posix" and _config_has_inline_secrets(data):
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ValueError(
                f"Refusing to load inline bearer secrets from overly permissive tokens config "
                f"'{path}' (mode {mode:04o}); restrict permissions with `chmod 600 {path}` or "
                "reference secrets via `token_file` / `token_env`."
            )

    return parse_tokens_config(data, base_dir=path.parent)


def load_tokens_from_env(env_var: str = TOKENS_ENV_VAR) -> list[TokenSpec]:
    """Load named/scoped bearer tokens from a JSON environment variable when set."""
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {env_var}: {exc}") from exc
    return parse_tokens_config(data, base_dir=None)


def validate_token_specs(tokens: Sequence[TokenSpec]) -> tuple[TokenSpec, ...]:
    """Validate that configured tokens are non-empty and free of duplicate names or secrets."""
    if not tokens:
        raise ValueError("At least one non-empty bearer token is required")

    validated: list[TokenSpec] = []
    seen_names: set[str] = set()
    seen_secrets: set[str] = set()
    for spec in tokens:
        clean_name = spec.name.strip() if isinstance(spec.name, str) else ""
        if not clean_name:
            raise ValueError("Token name must be non-empty")
        if clean_name in seen_names:
            raise ValueError(f"Duplicate token name configured: '{clean_name}'")
        clean_secret = spec.token.strip() if isinstance(spec.token, str) else ""
        if not clean_secret:
            raise ValueError(f"Token '{clean_name}' must have a non-empty secret")
        if clean_secret in seen_secrets:
            raise ValueError(f"Duplicate bearer token secret configured for '{clean_name}'")
        seen_names.add(clean_name)
        seen_secrets.add(clean_secret)
        validated.append(
            TokenSpec(
                name=clean_name,
                token=clean_secret,
                allow_tools=spec.allow_tools,
                source_env=spec.source_env,
            )
        )
    return tuple(validated)


def format_token_scopes_summary(tokens: Sequence[TokenSpec]) -> str:
    """Format token names and scopes for startup logging (never includes secrets)."""
    return ", ".join(f"{spec.name}={spec.scope_summary}" for spec in tokens)
