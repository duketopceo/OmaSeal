"""OmaSeal secret source for Hermes.

Resolves ``secrets.omaseal.env`` bindings (``ENV_VAR -> service/account``)
by driving OmaSeal's MCP stdio server (``omaseal mcp serve``).

The MCP path is deliberate. It is the only OmaSeal surface that runs agent
policy checks (mode open/ask/lock) and the per-secret AI manifest, and it
records access in the OmaSeal log. The CLI ``omaseal get`` path enforces
neither, so this plugin never calls it.

Safety properties:

* Read-only: only the ``omaseal_get`` MCP tool is called. No write tools.
* Never prompts: the child gets ``OMASEAL_GUI_PROMPT=off`` and stdin is a
  pipe, not a TTY. Any policy refusal comes back as an MCP error and fails
  the whole source closed.
* Never leaks values: secret values appear only in ``FetchResult.secrets``.
  Error and warning text never includes them.
* Never raises: every failure becomes a typed ``FetchResult`` error.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Mapping, Optional, Sequence, Tuple

from agent.secret_sources.base import (
    SECRET_SOURCE_API_VERSION,
    ErrorKind,
    FetchResult,
    SecretSource,
    is_valid_env_name,
    scrub_ansi,
)

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2024-11-05"
CLIENT_NAME = "hermes-omaseal"
CLIENT_VERSION = "0.1.0"
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_COMPONENT_LEN = 256
MAX_MESSAGE_CHARS = 400

_REF_PREFIX = "omaseal://"
_INITIALIZE_ID = 1
_FIRST_TOOL_ID = 2

# Mirrors OmaSeal's engine/refs.go validComponent charset so malformed
# references fail here with a clear warning instead of a tool error later.
_SERVICE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._~/-]{1,256}$")

# OmaSeal error text shape: "<message> (code: <code>, help: <help>)".
_TOOL_CODE_RE = re.compile(r"\(code:\s*([a-z_]+)")

_AGENT_ERROR_CODES = frozenset(
    {
        "agent_locked",
        "agent_unauthorized",
        "agent_policy_read",
        "manifest_denied",
        "manifest_error",
        "locked",
        "unlock_denied",
        "no_gui_session",
        "no_gui_prompter",
        "prompt_cancelled",
        "prompt_failed",
        "keyring_unavailable",
        "session_unreachable",
        "unlock_pending",
        "unlock_timeout",
    }
)
_NOT_CONFIGURED_CODES = frozenset({"store_uninitialized"})
_TIMEOUT_CODES = frozenset({"keyring_timeout"})
_MISSING_ERROR_CODES = frozenset({"not_found", "empty_value"})
_INVALID_NAME_CODES = frozenset({"invalid_name", "invalid_sort"})

# Minimal child environment. The parent process at fetch time holds every
# credential Hermes knows about; the MCP child needs only enough to find the
# binary, the user's OmaSeal config, and the OS keyring/D-Bus session.
_CHILD_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    # Not a secret. Without it a replica configured by environment alone
    # reads the wrong backend.
    "OMASEAL_REPLICA",
    "DBUS_SESSION_BUS_ADDRESS",
)


class _FetchFailure(Exception):
    """Internal signal carrying a typed FetchResult error."""

    def __init__(self, kind: ErrorKind, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


def _cap(text: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    """Scrub escape sequences, collapse whitespace, and cap length."""
    cleaned = " ".join(scrub_ansi(text or "").split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1] + "…"
    return cleaned


def parse_ref(raw: str) -> Tuple[str, str]:
    """Split ``service/account`` or ``omaseal://service/account``.

    The account may itself contain ``/`` (OmaSeal allows nested accounts);
    only the first separator splits service from account.
    """
    if not isinstance(raw, str):
        raise ValueError("reference must be a string")
    text = raw.strip()
    if not text:
        raise ValueError("reference is empty")
    if text[: len(_REF_PREFIX)].lower() == _REF_PREFIX:
        text = text[len(_REF_PREFIX):]
    service, sep, account = text.partition("/")
    if not sep or not service or not account:
        raise ValueError(f"malformed reference {raw!r}: want service/account")
    if not _SERVICE_RE.match(service):
        raise ValueError(
            f"invalid service in {raw!r}: allowed characters are [A-Za-z0-9._~-]"
        )
    if not _ACCOUNT_RE.match(account):
        raise ValueError(
            f"invalid account in {raw!r}: allowed characters are [A-Za-z0-9._~/-]"
        )
    if len(service) > MAX_COMPONENT_LEN or len(account) > MAX_COMPONENT_LEN:
        raise ValueError(f"reference {raw!r} exceeds {MAX_COMPONENT_LEN} bytes")
    return service, account


def _find_binary(cfg: Mapping[str, object]) -> Optional[Path]:
    raw = cfg.get("binary_path")
    if isinstance(raw, str) and raw.strip():
        candidate = Path(raw.strip()).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            # Resolve so Popen runs the exact file checked here. A bare
            # "./omaseal" would otherwise drop "./" and search PATH again.
            return candidate.resolve()
        return None
    found = shutil.which("omaseal")
    return Path(found).resolve() if found else None


def _timeout_from_cfg(cfg: Mapping[str, object]) -> float:
    raw = cfg.get("timeout_seconds")
    try:
        value = float(raw) if raw is not None else DEFAULT_TIMEOUT_SECONDS
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SECONDS
    # NaN and infinity pass a plain <= 0 check and break communicate();
    # treat any non-finite value as unset.
    if not math.isfinite(value) or value <= 0:
        return DEFAULT_TIMEOUT_SECONDS
    return min(value, 600.0)


def _collect_refs(
    cfg: Mapping[str, object],
) -> Tuple[list[Tuple[str, str, str]], list[str]]:
    """Validate the env map into (env_name, service, account) tuples."""
    refs: list[Tuple[str, str, str]] = []
    warnings: list[str] = []
    raw_map = cfg.get("env")
    if raw_map is None:
        return refs, warnings
    if not isinstance(raw_map, dict):
        warnings.append(
            "omaseal: secrets.omaseal.env must be a mapping of ENV_VAR to "
            "service/account; ignoring"
        )
        return refs, warnings
    for env_name, raw_ref in raw_map.items():
        if not isinstance(env_name, str) or not is_valid_env_name(env_name.strip()):
            warnings.append(
                f"omaseal: invalid environment variable name {env_name!r}; skipped"
            )
            continue
        name = env_name.strip()
        if not isinstance(raw_ref, str):
            warnings.append(
                f"omaseal: env.{name} must be a 'service/account' string; skipped"
            )
            continue
        try:
            service, account = parse_ref(raw_ref)
        except ValueError as exc:
            warnings.append(f"omaseal: env.{name}: {exc}; skipped")
            continue
        refs.append((name, service, account))
    return refs, warnings


def _child_environment() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key in _CHILD_ENV_ALLOWLIST}
    # Any OmaSeal path that would open a desktop dialog must fail instead of
    # blocking Hermes startup on an invisible prompt.
    env["OMASEAL_GUI_PROMPT"] = "off"
    env.setdefault("NO_COLOR", "1")
    return env


def _build_payload(unique_refs: Sequence[Tuple[str, str]]) -> str:
    messages: list[dict[str, object]] = [
        {
            "jsonrpc": "2.0",
            "id": _INITIALIZE_ID,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    for offset, (service, account) in enumerate(unique_refs):
        messages.append(
            {
                "jsonrpc": "2.0",
                "id": _FIRST_TOOL_ID + offset,
                "method": "tools/call",
                "params": {
                    "name": "omaseal_get",
                    "arguments": {"service": service, "account": account},
                },
            }
        )
    return "".join(json.dumps(msg) + "\n" for msg in messages)


def _parse_responses(stdout: str) -> dict[int, dict[str, object]]:
    responses: dict[int, dict[str, object]] = {}
    for line in (stdout or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            # Never echo the raw line: stdout can carry resolved secret values.
            raise _FetchFailure(
                ErrorKind.INTERNAL, "omaseal mcp emitted non-JSON output"
            ) from None
        if not isinstance(obj, dict):
            raise _FetchFailure(
                ErrorKind.INTERNAL, "omaseal mcp emitted an unexpected JSON frame"
            )
        msg_id = obj.get("id")
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            continue
        responses[msg_id] = obj
    return responses


def _classify_tool_error(text: str) -> Tuple[ErrorKind, str]:
    message = _cap(text) or "omaseal refused the request"
    match = _TOOL_CODE_RE.search(text or "")
    code = match.group(1) if match else ""
    if code in _AGENT_ERROR_CODES:
        kind = ErrorKind.AUTH_FAILED
    elif code in _NOT_CONFIGURED_CODES:
        kind = ErrorKind.NOT_CONFIGURED
    elif code in _TIMEOUT_CODES:
        kind = ErrorKind.TIMEOUT
    elif code in _MISSING_ERROR_CODES:
        kind = ErrorKind.EMPTY_VALUE
    elif code in _INVALID_NAME_CODES:
        kind = ErrorKind.REF_INVALID
    else:
        kind = ErrorKind.INTERNAL
    if not message.lower().startswith("omaseal"):
        message = "omaseal: " + message
    return kind, message


def _stderr_tail(stderr: str) -> str:
    lines = [line for line in scrub_ansi(stderr or "").splitlines() if line.strip()]
    return _cap(lines[-1] if lines else "", 200)


def _call_get_refs(
    binary: Path, unique_refs: Sequence[Tuple[str, str]], timeout: float
) -> dict[Tuple[str, str], Tuple[str, list[str]]]:
    """Run one MCP session and resolve every reference read-only."""
    payload = _build_payload(unique_refs)
    argv = [str(binary), "mcp", "serve"]
    try:
        proc = subprocess.Popen(  # noqa: S603 — argv list, no shell
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_child_environment(),
        )
    except OSError as exc:
        raise _FetchFailure(
            ErrorKind.BINARY_MISSING,
            f"omaseal binary could not be executed: {_cap(exc.strerror or 'exec failed', 120)}",
        ) from None

    try:
        stdout, stderr = proc.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.communicate(timeout=5)
        raise _FetchFailure(
            ErrorKind.TIMEOUT,
            f"omaseal mcp serve did not answer within {timeout:g}s",
        ) from None

    responses = _parse_responses(stdout)
    init = responses.get(_INITIALIZE_ID)
    if init is None or not isinstance(init.get("result"), dict):
        if proc.returncode != 0:
            tail = _stderr_tail(stderr)
            detail = f": {tail}" if tail else ""
            raise _FetchFailure(
                ErrorKind.INTERNAL,
                f"omaseal mcp serve exited with status {proc.returncode}{detail}",
            )
        raise _FetchFailure(
            ErrorKind.INTERNAL, "omaseal mcp serve did not answer initialize"
        )

    resolved: dict[Tuple[str, str], Tuple[str, list[str]]] = {}
    for offset, (service, account) in enumerate(unique_refs):
        ref = f"{service}/{account}"
        resp = responses.get(_FIRST_TOOL_ID + offset)
        if resp is None:
            raise _FetchFailure(
                ErrorKind.INTERNAL, f"omaseal mcp gave no response for {ref}"
            )
        rpc_error = resp.get("error")
        if rpc_error is not None:
            detail = rpc_error.get("message") if isinstance(rpc_error, dict) else rpc_error
            raise _FetchFailure(
                ErrorKind.INTERNAL,
                _cap(f"omaseal mcp JSON-RPC error for {ref}: {detail}"),
            )
        result = resp.get("result")
        if not isinstance(result, dict):
            raise _FetchFailure(
                ErrorKind.INTERNAL, f"omaseal mcp returned no result for {ref}"
            )
        content = result.get("content")
        if not isinstance(content, list):
            raise _FetchFailure(
                ErrorKind.INTERNAL, f"omaseal mcp returned malformed content for {ref}"
            )
        texts = [
            block["text"]
            for block in content
            if isinstance(block, dict) and isinstance(block.get("text"), str)
        ]
        if result.get("isError"):
            kind, message = _classify_tool_error(texts[0] if texts else "")
            raise _FetchFailure(kind, message)
        value = texts[0] if texts else ""
        if value == "":
            raise _FetchFailure(
                ErrorKind.EMPTY_VALUE, f"omaseal returned an empty value for {ref}"
            )
        # The engine's rotation block embeds operator free text (who/why).
        # Forward only a fixed notice: the free text could contain the value.
        warnings: list[str] = []
        for extra in texts[1:]:
            if not extra.strip():
                continue
            if "rotation" in extra.lower():
                warnings.append(
                    f"omaseal: {service}/{account}: flagged for rotation in "
                    "OmaSeal; rotate it and clear the flag"
                )
            else:
                warnings.append(
                    f"omaseal: {service}/{account}: OmaSeal attached an "
                    "additional notice; check the item in OmaSeal"
                )
        resolved[(service, account)] = (value, warnings)
    return resolved


class OmasealSource(SecretSource):
    """Hermes secret source backed by the OmaSeal system keyring."""

    name = "omaseal"
    label = "OmaSeal"
    shape = "mapped"
    scheme = "omaseal"
    api_version = SECRET_SOURCE_API_VERSION

    def override_existing(self, cfg: dict) -> bool:
        # Same rationale as 1Password: an explicit VAR→ref binding is the
        # strongest intent there is; a stale .env line must not defeat it.
        return bool(isinstance(cfg, dict) and cfg.get("override_existing", True))

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "env": {
                "description": "Map of ENV_VAR -> service/account (or omaseal://service/account)",
                "default": {},
            },
            "binary_path": {
                "description": "Pin the omaseal binary (empty = resolve via PATH)",
                "default": "",
            },
            "timeout_seconds": {
                "description": "Wall-clock budget for the `omaseal mcp serve` session",
                "default": DEFAULT_TIMEOUT_SECONDS,
            },
            "override_existing": {
                "description": "Resolved values overwrite .env/shell values",
                "default": True,
            },
        }

    def remediation(self, kind: Optional[ErrorKind], cfg: dict) -> str:
        if kind in (ErrorKind.AUTH_FAILED, ErrorKind.AUTH_EXPIRED):
            return (
                "OmaSeal refused the read. Unlock the store once from your "
                "desktop session (`omaseal agent unlock` or the OmaSeal panel), "
                "then re-run Hermes. If the error says session_unreachable, "
                "run Hermes from the desktop session or set XDG_RUNTIME_DIR. "
                "If it says unlock_pending, answer the open unlock prompt first. "
                "Check `omaseal agent status` and ~/.config/omaseal/ai-manifest.txt."
            )
        if kind == ErrorKind.BINARY_MISSING:
            return "Install the omaseal CLI or set secrets.omaseal.binary_path."
        if kind == ErrorKind.NOT_CONFIGURED:
            return (
                "Add secrets.omaseal.env entries (ENV_VAR: service/account) "
                "and set secrets.omaseal.enabled: true."
            )
        if kind == ErrorKind.TIMEOUT:
            return (
                "Raise secrets.omaseal.timeout_seconds or check whether the "
                "OmaSeal store unlock is waiting on the OS keyring."
            )
        if kind == ErrorKind.EMPTY_VALUE:
            return (
                "Confirm the entry exists with `omaseal ls <service>` and is "
                "allowed in the AI manifest."
            )
        if kind == ErrorKind.REF_INVALID:
            return "Fix the service/account names in secrets.omaseal.env."
        if kind == ErrorKind.INTERNAL:
            return "Run `omaseal doctor` and `omaseal mcp serve` by hand to inspect."
        return super().remediation(kind, cfg)

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        cfg = cfg if isinstance(cfg, dict) else {}
        warnings: list[str] = []
        binary: Optional[Path] = None
        try:
            binary = _find_binary(cfg)
            if binary is None:
                return FetchResult(
                    error=(
                        "omaseal binary not found (set secrets.omaseal.binary_path "
                        "or put omaseal on PATH)"
                    ),
                    error_kind=ErrorKind.BINARY_MISSING,
                )
            entries, ref_warnings = _collect_refs(cfg)
            warnings.extend(ref_warnings)
            if not entries:
                return FetchResult(
                    warnings=warnings,
                    error=(
                        "secrets.omaseal.env has no valid ENV_VAR: service/account "
                        "entries"
                    ),
                    error_kind=ErrorKind.NOT_CONFIGURED,
                    binary_path=binary,
                )

            unique_refs = list(
                dict.fromkeys((service, account) for _, service, account in entries)
            )
            outcomes = _call_get_refs(binary, unique_refs, _timeout_from_cfg(cfg))

            secrets: dict[str, str] = {}
            warned_refs: set[tuple[str, str]] = set()
            for env_name, service, account in entries:
                value, rotation_warnings = outcomes[(service, account)]
                secrets[env_name] = value
                if (service, account) in warned_refs:
                    continue
                warned_refs.add((service, account))
                for note in rotation_warnings:
                    warnings.append(f"omaseal: {service}/{account}: {note}")
            return FetchResult(secrets=secrets, warnings=warnings, binary_path=binary)
        except _FetchFailure as exc:
            return FetchResult(
                warnings=warnings,
                error=exc.message,
                error_kind=exc.kind,
                binary_path=binary,
            )
        except Exception as exc:  # noqa: BLE001 — contract: fetch must never raise
            # Type name only: exception text from lower layers could carry
            # unexpected content, and nothing here may reach logs with values.
            logger.warning("omaseal secret source failed: %s", type(exc).__name__)
            return FetchResult(
                warnings=warnings,
                error=f"omaseal secret source failed ({type(exc).__name__})",
                error_kind=ErrorKind.INTERNAL,
                binary_path=binary,
            )
