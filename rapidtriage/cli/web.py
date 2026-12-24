"""Entry points for the rapidtriage local web UI server."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import textwrap
from contextlib import nullcontext
from pathlib import Path

from .. import __version__
from ..core.app_log import configured_log_file, uvicorn_log_config
from ..core.case_access_policy import CASE_ACCESS_ENV, load_case_access_policy
from ..core.case_catalog import default_case_catalog_path
from ..core.local_paths import (
    ANALYSIS_OUTPUT_ROOTS_ENV,
    ANALYSIS_ROOTS_ENV,
    CASE_DB_ROOTS_ENV,
    configured_root_entries,
    overlapping_roots,
    path_within,
)
from ..core.user_tokens import (
    TOKEN_MIN_LENGTH,
    TOKENS_FILE_ENV,
    configured_tokens_file,
    load_user_tokens,
)
from .helpers import add_web_arguments, resolved_path
from .instance import (
    ServerAlreadyRunning,
    browser_host,
    claimed_address,
    when_server_answers,
)

try:
    import resource
except ImportError:  # Windows: no RLIMIT_NOFILE
    resource = None

#: Soft open-file limit asked for at start (audit GAP-10): macOS terminals often start at 256,
#: and about 245 idle connections then stalled the server for every client.
OPEN_FILES_TARGET = 8192
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
LIMIT_CONCURRENCY_ENV = "RAPIDTRIAGE_LIMIT_CONCURRENCY"
#: Concurrent connections + requests before uvicorn answers 503; at most half the open-file limit.
DEFAULT_LIMIT_CONCURRENCY = 1000
KEEP_ALIVE_SECONDS = 5
#: In-flight requests get this long after SIGTERM / Ctrl-C before uvicorn cancels them.
GRACEFUL_SHUTDOWN_SECONDS = 10


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def raise_open_file_limit() -> tuple[int, int] | None:
    """Raise the soft ``RLIMIT_NOFILE`` toward the hard limit (at most ``OPEN_FILES_TARGET``).

    Returns ``(before, now)`` soft limits, or ``None`` where unknown (Windows, unlimited).
    A refused raise is ignored: the server starts with the limit it has.
    """
    if resource is None:
        return None
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return None
    if soft == resource.RLIM_INFINITY:
        return None
    wanted = OPEN_FILES_TARGET if hard == resource.RLIM_INFINITY else min(OPEN_FILES_TARGET, hard)
    if soft >= wanted:
        return soft, soft
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    except (OSError, ValueError):
        return soft, soft
    return soft, wanted


def server_limit_concurrency(open_files: int | None) -> int:
    """``RAPIDTRIAGE_LIMIT_CONCURRENCY`` (a positive integer), else the default capped at half ``open_files``."""
    raw = os.environ.get(LIMIT_CONCURRENCY_ENV, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    if open_files is None:
        return DEFAULT_LIMIT_CONCURRENCY
    return max(16, min(DEFAULT_LIMIT_CONCURRENCY, open_files // 2))


def build_web_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rapidtriage-web",
        description="Start the local rapidtriage web UI and API server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage-web
              rapidtriage-web --host 127.0.0.1 --port 8765
              rapidtriage-web --remote --host 0.0.0.0 --token <token>
            """
        ),
    )
    parser.add_argument("--version", action="version", version=f"rapidtriage {__version__}")
    add_web_arguments(parser)
    return parser


def require_server_roots(reason: str) -> None:
    """Refuse to start unless both server root lists are set and no evidence root overlaps an output root.

    Any client that can reach a non-loopback (or ``--remote``) server must stay
    inside them: without them a token holder (or anyone, with
    ``--allow-remote-without-auth``) runs and reads any server path as evidence
    through source-file and writes output anywhere (R1, R10), and the picker lists
    the whole server file system (R2). An output root (or a case-DB root) that is,
    contains, or lies in an evidence root puts run output (case databases) inside
    the evidence; so does a default case catalog (the server account's
    ``~/.rapidtriage/case-catalog.json``, used when a request names none) inside one.
    """
    entries = {env: configured_root_entries(env) for env in (ANALYSIS_ROOTS_ENV, ANALYSIS_OUTPUT_ROOTS_ENV)}
    missing = [env for env, values in entries.items() if not values]
    if missing:
        raise RuntimeError(
            f"{reason} requires server roots: set {' and '.join(missing)} "
            "(os.pathsep-separated absolute local folders: evidence inputs / run outputs)."
        )
    for env, wanted in ((ANALYSIS_OUTPUT_ROOTS_ENV, "run output"), (CASE_DB_ROOTS_ENV, "case databases")):
        overlaps = overlapping_roots(entries[ANALYSIS_ROOTS_ENV], configured_root_entries(env))
        if overlaps:
            listed = "; ".join(f"{evidence} <-> {other}" for evidence, other in overlaps)
            raise RuntimeError(
                f"{reason}: {env} must not be, contain, or lie inside a "
                f"{ANALYSIS_ROOTS_ENV} folder ({wanted} would land in evidence): {listed}"
            )
    default_catalog = str(default_case_catalog_path())
    inside = [evidence for evidence in entries[ANALYSIS_ROOTS_ENV] if path_within(default_catalog, evidence)]
    if inside:
        raise RuntimeError(
            f"{reason}: the default case catalog {default_catalog} lies inside a "
            f"{ANALYSIS_ROOTS_ENV} folder (case catalogs would land in evidence): {'; '.join(inside)}"
        )


def _use_per_user_tokens(tokens_path: Path, auth_token: str | None, *, auth_off: bool) -> None:
    """Check that per-user tokens are the only authentication setting and hand the file to the app."""
    # Per-user tokens name who acts on every API call; a shared token or no-auth beside
    # them would let someone act unattributed. Only a count is printed, never the file.
    if auth_off:
        raise RuntimeError(
            f"{TOKENS_FILE_ENV} needs API authentication: drop RAPIDTRIAGE_DISABLE_AUTH / --allow-remote-without-auth."
        )
    if auth_token or os.environ.get("RAPIDTRIAGE_TOKEN") or os.environ.get("RAPIDTRIAGE_AUTH_TOKEN"):
        raise RuntimeError(
            f"{TOKENS_FILE_ENV} replaces the single API token: drop --token/--auth-token "
            "and RAPIDTRIAGE_TOKEN / RAPIDTRIAGE_AUTH_TOKEN."
        )
    users = load_user_tokens(tokens_path)
    # The uvicorn-imported app reads the same file whatever its working directory.
    os.environ[TOKENS_FILE_ENV] = str(tokens_path.resolve())
    print(
        f"RapidTriage API: per-user tokens for {len(users.entries)} users; "
        "each person opens the console with their own token.",
        flush=True,
    )
    for warning in users.warnings:
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)


def _use_case_access_policy(policy_value: str, tokens_path: Path | None) -> None:
    """Validate the case access policy and hand its absolute path to the app."""
    if tokens_path is None:
        raise RuntimeError(f"{CASE_ACCESS_ENV} requires per-user tokens")
    try:
        policy_path = resolved_path(policy_value)
        if any(
            path_within(str(policy_path), root)
            for env in (ANALYSIS_ROOTS_ENV, ANALYSIS_OUTPUT_ROOTS_ENV, CASE_DB_ROOTS_ENV)
            for root in configured_root_entries(env)
        ):
            raise ValueError("case access file must be outside case data roots")
        load_case_access_policy(policy_path)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"{CASE_ACCESS_ENV} must name a readable, valid policy outside case data roots") from exc
    os.environ[CASE_ACCESS_ENV] = str(policy_path)


def _announce_session_token(host: str, port: int) -> str:
    """Set and print the API token of a local session (``RAPIDTRIAGE_AUTH_TOKEN``, else a fresh one)."""
    import secrets

    auth_token = os.environ.get("RAPIDTRIAGE_AUTH_TOKEN") or secrets.token_urlsafe(32)
    os.environ["RAPIDTRIAGE_AUTH_TOKEN"] = auth_token
    print("RapidTriage API token required for /api routes.", flush=True)
    print(flush=True)
    print(f"    Open this URL in your browser:  http://{browser_host(host)}:{port}/#token={auth_token}", flush=True)
    print(flush=True)
    print(f"(or paste this token into the console token field / localStorage rapidtriage.authToken: {auth_token})", flush=True)
    return auth_token


def _print_open_file_limit(before: int, now: int, limit_concurrency: int) -> None:
    raised = f" (raised from {before})" if now > before else ""
    print(
        f"Open-file limit {now}{raised}; at most {limit_concurrency} concurrent connections "
        f"(503 beyond; {LIMIT_CONCURRENCY_ENV}).",
        flush=True,
    )
    if now <= 1024:
        print(
            f"Open-file limit is only {now}: for many LAN clients raise it before starting "
            "(`ulimit -n 4096`, or LimitNOFILE for a service).",
            flush=True,
        )


def run_web_server(
    host: str,
    port: int,
    reload: bool = False,
    auth_token: str | None = None,
    allow_remote_without_auth: bool = False,
    crash_log_dir: str | None = None,
    remote: bool = False,
) -> int:
    if remote and allow_remote_without_auth:
        raise RuntimeError("--remote and --allow-remote-without-auth are mutually exclusive: --remote keeps API auth on.")
    disable_auth = _env_flag("RAPIDTRIAGE_DISABLE_AUTH")
    if remote and disable_auth:
        raise RuntimeError(
            "--remote requires API authentication but RAPIDTRIAGE_DISABLE_AUTH is set. "
            "Unset RAPIDTRIAGE_DISABLE_AUTH or drop --remote; refusing to weaken authentication silently."
        )
    if disable_auth and auth_token:
        raise RuntimeError(
            "conflicting authentication settings: RAPIDTRIAGE_DISABLE_AUTH cannot be combined with "
            "--auth-token; refusing to weaken authentication silently."
        )
    tokens_path = configured_tokens_file()
    if tokens_path is not None:
        _use_per_user_tokens(tokens_path, auth_token, auth_off=disable_auth or allow_remote_without_auth)
    if remote and tokens_path is None:
        # --remote is the supported non-loopback path: a token is mandatory so
        # /api auth and the Host/Origin gates stay on. RAPIDTRIAGE_TOKEN is the
        # documented env source; RAPIDTRIAGE_AUTH_TOKEN is accepted as the
        # channel the server process actually reads.
        auth_token = auth_token or os.environ.get("RAPIDTRIAGE_TOKEN") or os.environ.get("RAPIDTRIAGE_AUTH_TOKEN")
        if not auth_token:
            raise RuntimeError(
                "--remote requires an API token: pass --token (or --auth-token), "
                f"set RAPIDTRIAGE_TOKEN / RAPIDTRIAGE_AUTH_TOKEN, or give per-user tokens in {TOKENS_FILE_ENV}."
            )
    elif host not in LOOPBACK_HOSTS and not auth_token and tokens_path is None and not allow_remote_without_auth:
        raise RuntimeError(
            "Refusing to bind RapidTriage to a non-localhost interface without --auth-token. "
            "Use --auth-token, --remote with a token, or --allow-remote-without-auth if you understand the risk."
        )
    shared_token = auth_token or os.environ.get("RAPIDTRIAGE_AUTH_TOKEN") or ""
    if 0 < len(shared_token) < TOKEN_MIN_LENGTH:
        print(
            f"WARNING: the API token is shorter than {TOKEN_MIN_LENGTH} characters and easy to guess; "
            "use a random one, for example: python -c \"import secrets; print(secrets.token_urlsafe(32))\"",
            file=sys.stderr,
            flush=True,
        )
    if remote or host not in LOOPBACK_HOSTS:
        require_server_roots("--remote" if remote else f"binding to non-loopback host {host}")
    policy_value = os.environ.get(CASE_ACCESS_ENV)
    if tokens_path is not None and (remote or host not in LOOPBACK_HOSTS) and not policy_value:
        raise RuntimeError(f"remote per-user operation requires {CASE_ACCESS_ENV}: assign workspace case grants.")
    if policy_value:
        _use_case_access_policy(policy_value, tokens_path)
    if remote and host not in LOOPBACK_HOSTS:
        print(
            "WARNING: RapidTriage remote mode is localhost-tool-grade: API token auth and "
            f"Host/Origin gates stay on for {host}:{port}, but traffic is plaintext HTTP. "
            "Put a TLS-terminating reverse proxy in front for real remote access, and set "
            "RAPIDTRIAGE_ALLOWED_HOSTS to the serving hostname so Host checks pass.",
            file=sys.stderr,
        )
    try:
        import uvicorn
    except ImportError as exc:
        raise RuntimeError("rapidtriage web requires the 'web' extra: pip install 'rapidtriage[web]'") from exc
    try:
        with claimed_address(host, port):
            _serve(
                uvicorn,
                host,
                port,
                reload=reload,
                auth_token=auth_token,
                disable_auth=disable_auth,
                allow_remote_without_auth=allow_remote_without_auth,
                per_user_tokens=tokens_path is not None,
                crash_log_dir=crash_log_dir,
            )
    except ServerAlreadyRunning as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 1
    return 0


def _serve(
    uvicorn,
    host: str,
    port: int,
    *,
    reload: bool,
    auth_token: str | None,
    disable_auth: bool,
    allow_remote_without_auth: bool,
    per_user_tokens: bool,
    crash_log_dir: str | None,
) -> None:
    """Set up the session of a server that owns ``host``:``port`` and run it until it is stopped."""
    if disable_auth:
        os.environ.pop("RAPIDTRIAGE_AUTH_TOKEN", None)
        print("RapidTriage API authentication DISABLED for this local session.", flush=True)
    elif not auth_token and not per_user_tokens and not allow_remote_without_auth:
        auth_token = _announce_session_token(host, port)
    if allow_remote_without_auth:
        # uvicorn re-imports `rapidtriage.api.app:app` (module-scope
        # `app = create_app()`), so auth cannot be passed as an explicit flag;
        # the environment variable is the only channel that reaches it.
        os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = "1"
        if host not in LOOPBACK_HOSTS:
            print(
                "WARNING: RapidTriage API authentication is DISABLED while binding to "
                f"non-loopback host {host}:{port}. Any client that can reach this port "
                "can read evidence metadata, run scans, and write case databases. "
                "Use --auth-token unless you fully control the network segment.",
                file=sys.stderr,
            )
    print(f"Starting rapidtriage web UI at http://{host}:{port}", flush=True)
    if auth_token:
        os.environ["RAPIDTRIAGE_AUTH_TOKEN"] = auth_token
    if crash_log_dir:
        os.environ["RAPIDTRIAGE_CRASH_LOG_DIR"] = str(resolved_path(crash_log_dir))
    no_browser = _env_flag("RAPIDTRIAGE_NO_BROWSER")
    browser = nullcontext()
    if host in LOOPBACK_HOSTS and not reload and not no_browser:
        # First-run friction: open the console automatically. The #token=
        # fragment is never sent over the wire; the page reads it once,
        # stores it, and strips it from the address bar.
        import webbrowser

        fragment = f"/#token={auth_token}" if auth_token else ""
        browser = when_server_answers(host, port, lambda: webbrowser.open(f"http://{browser_host(host)}:{port}{fragment}"))
    limits = raise_open_file_limit()
    limit_concurrency = server_limit_concurrency(limits[1] if limits else None)
    if limits is not None:
        _print_open_file_limit(*limits, limit_concurrency)
    options: dict[str, object] = {}
    log_file = configured_log_file()
    if log_file is not None:
        from uvicorn.config import LOGGING_CONFIG

        options["log_config"] = uvicorn_log_config(LOGGING_CONFIG, log_file)
        logging.getLogger(__name__).info("web server starting: version %s, port %s", __version__, port)
    with browser:
        uvicorn.run(
            "rapidtriage.api.app:app",
            host=host,
            port=port,
            reload=reload,
            limit_concurrency=limit_concurrency,
            timeout_keep_alive=KEEP_ALIVE_SECONDS,
            timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_SECONDS,
            **options,
        )


def web_main(argv=None) -> int:
    parser = build_web_parser()
    args = parser.parse_args(argv)
    try:
        return run_web_server(
            args.host,
            args.port,
            args.reload,
            args.auth_token,
            args.allow_remote_without_auth,
            args.crash_log_dir,
            remote=args.remote,
        )
    except RuntimeError as exc:
        parser.error(str(exc))
    return 2

__all__ = ["build_web_parser", "run_web_server", "web_main"]
