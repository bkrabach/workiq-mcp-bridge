"""Thin Click CLI wrapper around the workiq_mcp_bridge library."""

from __future__ import annotations

import json
import logging
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import click

from workiq_mcp_bridge.bridge import (
    DEFAULT_UPSTREAM_ARGS,
    DEFAULT_UPSTREAM_COMMAND,
)
from workiq_mcp_bridge.server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    TOKENS_ENV_VAR,
    generate_token_file,
    load_tokens_from_env,
    run_server,
)


def _default_token_file() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/WorkIQBridge/auth-token"
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "WorkIQBridge" / "auth-token"
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "workiq-bridge" / "auth-token"


DEFAULT_TOKEN_FILE = _default_token_file()


@click.group()
def main() -> None:
    """Local loopback Streamable HTTP MCP bridge for @microsoft/workiq."""


@main.command()
@click.option("--host", default=DEFAULT_HOST, show_default=True, help="Bind host (loopback only by default).")
@click.option("--port", default=DEFAULT_PORT, type=int, show_default=True, help="TCP port to bind.")
@click.option(
    "--token-file",
    default=None,
    type=click.Path(path_type=Path),
    help=f"Path to 0600 bearer token file (defaults to {DEFAULT_TOKEN_FILE} when --tokens-file/{TOKENS_ENV_VAR} is unset).",
)
@click.option(
    "--tokens-file",
    envvar="WORKIQ_BRIDGE_TOKENS_FILE",
    default=None,
    type=click.Path(path_type=Path),
    help="Path to TOML or JSON config file defining named/scoped bearer tokens.",
)
@click.option(
    "--allow-tools",
    default=None,
    help="Optional tool allowlist or preset (e.g. 'read-only', 'fetch,retrieve', or '*') for --token-file.",
)
@click.option(
    "--command",
    default=DEFAULT_UPSTREAM_COMMAND,
    show_default=True,
    help="Upstream stdio MCP executable.",
)
@click.option(
    "--arg",
    "args",
    multiple=True,
    help="Upstream argument (repeatable). Defaults to signed-in workiq mcp args when omitted.",
)
@click.option(
    "--timeout",
    default=120.0,
    type=float,
    show_default=True,
    help="Per-call upstream RPC timeout in seconds.",
)
@click.option(
    "--allow-non-loopback",
    is_flag=True,
    default=False,
    help="Explicitly allow binding a non-loopback address (requires bearer authentication).",
)
@click.option(
    "--no-warm-start",
    is_flag=True,
    default=False,
    help="Defer starting upstream process until the first /mcp request.",
)
def serve(
    host: str,
    port: int,
    token_file: Path | None,
    tokens_file: Path | None,
    allow_tools: str | None,
    command: str,
    args: tuple[str, ...],
    timeout: float,
    allow_non_loopback: bool,
    no_warm_start: bool,
) -> None:
    """Run the loopback HTTP MCP bridge."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    resolved_args = args if args else DEFAULT_UPSTREAM_ARGS
    try:
        env_tokens = load_tokens_from_env()
        effective_token_file = token_file
        if effective_token_file is None and tokens_file is None and not env_tokens:
            effective_token_file = DEFAULT_TOKEN_FILE
        run_server(
            host=host,
            port=port,
            token_file=effective_token_file,
            tokens_file=tokens_file,
            tokens=env_tokens or None,
            allow_tools=allow_tools,
            command=command,
            args=resolved_args,
            timeout=timeout,
            allow_non_loopback=allow_non_loopback,
            warm_start=not no_warm_start,
        )
    except (ValueError, TypeError, FileNotFoundError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--host", default=DEFAULT_HOST, show_default=True, help="Bridge host.")
@click.option("--port", default=DEFAULT_PORT, type=int, show_default=True, help="Bridge port.")
@click.option("--timeout", default=5.0, type=float, show_default=True, help="HTTP timeout in seconds.")
def health(host: str, port: int, timeout: float) -> None:
    """Query the bridge /health endpoint."""
    url = f"http://{host}:{port}/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise click.ClickException(f"Bridge health check failed ({url}): {exc}") from exc

    click.echo(json.dumps(payload, indent=2))
    if payload.get("status") != "ok":
        sys.exit(1)


@main.command("init-token")
@click.option(
    "--token-file",
    default=str(DEFAULT_TOKEN_FILE),
    type=click.Path(path_type=Path),
    show_default=True,
    help="Destination path for the 0600 bearer token file.",
)
@click.option("--force", is_flag=True, default=False, help="Overwrite an existing token file.")
def init_token(token_file: Path, force: bool) -> None:
    """Generate a 32-byte random hex bearer token file (mode 0600) without printing it."""
    try:
        path = generate_token_file(token_file, force=force)
    except FileExistsError as exc:
        raise click.ClickException(f"{exc} (pass --force to rotate)") from exc
    click.echo(f"Created 0600 bearer token at {path}")


if __name__ == "__main__":
    main()
