"""Tests for the OmaSeal Hermes secret source.

Run from integrations/hermes with the Hermes runtime:

    PYTHONPATH="$HOME/.hermes/hermes-agent" \\
      "$HOME/.hermes/hermes-agent/venv/bin/python" -m unittest discover -s tests -v

Unit tests drive a fake `omaseal` executable that speaks the same newline
JSON-RPC protocol as `omaseal mcp serve`. The integration test loads the
plugin through Hermes' real PluginManager and secret-source registry when
hermes-agent is importable.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parents[1]
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

from omaseal_source import OmasealSource, parse_ref  # noqa: E402
from agent.secret_sources.base import (  # noqa: E402
    SECRET_SOURCE_API_VERSION,
    ErrorKind,
    FetchResult,
    SecretSource,
)

SECRET = "sk-fake-secret-value-9f2c"

FAKE_SERVER = r'''#!{python}
import json, os, sys, time

ARGV_LOG = {argv_log!r}
ENV_DUMP = {env_dump!r}
MODE = {mode!r}
TABLE = {table!r}

with open(ARGV_LOG, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]))
with open(ENV_DUMP, "w", encoding="utf-8") as fh:
    json.dump({{"keys": sorted(os.environ), "gui": os.environ.get("OMASEAL_GUI_PROMPT")}}, fh)

if MODE == "crash":
    sys.stderr.write("omaseal: simulated startup failure\n")
    sys.exit(3)

if MODE == "garbage":
    sys.stdout.write('this is not json {leak}\n')
    sys.stdout.flush()
    sys.exit(0)


def reply(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        reply({{"jsonrpc": "2.0", "id": mid, "result": {{
            "protocolVersion": "2024-11-05",
            "serverInfo": {{"name": "omaseal", "version": "fake"}},
            "capabilities": {{"tools": {{}}}},
        }}}})
    elif method == "tools/call":
        if MODE == "hang":
            time.sleep(30)
        name = msg["params"]["name"]
        args = msg["params"].get("arguments", {{}})
        if name != "omaseal_get":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "unexpected tool " + name}}],
                "isError": True,
            }}}})
            continue
        if MODE == "locked":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "agent access is locked (code: agent_locked, help: omaseal agent mode open)"}}],
                "isError": True,
            }}}})
            continue
        if MODE == "store_locked":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "store locked (code: locked, help: omaseal agent unlock (or run omaseal get in a terminal))"}}],
                "isError": True,
            }}}})
            continue
        if MODE == "unreachable":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "login session runtime dir is not reachable from this shell (code: session_unreachable, help: run from the desktop session, or export XDG_RUNTIME_DIR=/run/user/$(id -u))"}}],
                "isError": True,
            }}}})
            continue
        if MODE == "pending":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "another OmaSeal unlock prompt is still open (code: unlock_pending, help: answer or cancel the other OmaSeal unlock prompt, then retry)"}}],
                "isError": True,
            }}}})
            continue
        if MODE == "denied":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "AI manifest denies agent access to openrouter/default (code: manifest_denied, help: omaseal manifest check openrouter default)"}}],
                "isError": True,
            }}}})
            continue
        if MODE == "empty":
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": ""}}],
            }}}})
            continue
        key = str(args.get("service", "")) + "/" + str(args.get("account", ""))
        entry = TABLE.get(key)
        if entry is None:
            reply({{"jsonrpc": "2.0", "id": mid, "result": {{
                "content": [{{"type": "text", "text": "secret not found (code: not_found, help: omaseal ls " + str(args.get("service", "")) + ")"}}],
                "isError": True,
            }}}})
            continue
        content = [{{"type": "text", "text": entry["value"]}}]
        if entry.get("warning"):
            content.append({{"type": "text", "text": entry["warning"]}})
        reply({{"jsonrpc": "2.0", "id": mid, "result": {{"content": content}}}})
    else:
        reply({{"jsonrpc": "2.0", "id": mid, "error": {{"code": -32601, "message": "method not found"}}}})
'''


def write_fake(
    directory: Path,
    *,
    mode: str = "ok",
    table: dict | None = None,
    leak: str = "STDOUT_LEAK_MARKER",
    name: str = "omaseal",
) -> tuple[Path, Path, Path]:
    """Write an executable fake `omaseal` binary into ``directory``."""
    argv_log = directory / f"{name}.argv.json"
    env_dump = directory / f"{name}.env.json"
    binary = directory / name
    binary.write_text(
        FAKE_SERVER.format(
            python=sys.executable,
            argv_log=str(argv_log),
            env_dump=str(env_dump),
            mode=mode,
            table=table or {},
            leak=leak,
        ),
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return binary, argv_log, env_dump


class OmasealSourceTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.source = OmasealSource()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def cfg(self, **overrides: object) -> dict:
        cfg: dict = {
            "enabled": True,
            "env": {"TEST_TOKEN": "svc/acct"},
        }
        cfg.update(overrides)
        return cfg

    # -- contract ---------------------------------------------------------

    def test_contract_attributes(self) -> None:
        self.assertIsInstance(self.source, SecretSource)
        self.assertEqual(self.source.name, "omaseal")
        self.assertEqual(self.source.label, "OmaSeal")
        self.assertEqual(self.source.shape, "mapped")
        self.assertEqual(self.source.scheme, "omaseal")
        self.assertEqual(self.source.api_version, SECRET_SOURCE_API_VERSION)
        self.assertIsInstance(self.source.config_schema(), dict)
        self.assertFalse(self.source.is_enabled({}))
        self.assertTrue(self.source.is_enabled({"enabled": True}))
        self.assertTrue(self.source.override_existing({"enabled": True}))
        self.assertFalse(
            self.source.override_existing({"enabled": True, "override_existing": False})
        )

    def test_parse_ref_forms(self) -> None:
        self.assertEqual(parse_ref("svc/acct"), ("svc", "acct"))
        self.assertEqual(parse_ref("omaseal://svc/acct"), ("svc", "acct"))
        self.assertEqual(parse_ref("OMASEAL://svc/nested/acct"), ("svc", "nested/acct"))
        for bad in ("", "svc", "/acct", "svc/", "sv c/acct", "svc/ac ct", 42):
            with self.assertRaises(ValueError):
                parse_ref(bad)  # type: ignore[arg-type]

    # -- failures before MCP ----------------------------------------------

    def test_missing_binary(self) -> None:
        result = self.source.fetch(
            self.cfg(binary_path=str(self.tmp / "does-not-exist")), self.tmp
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.BINARY_MISSING)
        self.assertEqual(result.secrets, {})

    def test_no_valid_entries_is_not_configured(self) -> None:
        binary, _, _ = write_fake(self.tmp)
        result = self.source.fetch(
            {"enabled": True, "env": {}, "binary_path": str(binary)}, self.tmp
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.NOT_CONFIGURED)
        self.assertEqual(result.secrets, {})

    def test_invalid_entries_skipped_with_warnings(self) -> None:
        binary, argv_log, _ = write_fake(
            self.tmp, table={"svc/acct": {"value": SECRET}}
        )
        result = self.source.fetch(
            self.cfg(
                binary_path=str(binary),
                env={
                    "TEST_TOKEN": "svc/acct",
                    "BAD-NAME": "svc/acct",
                    "NOT_A_STRING": 42,
                    "MALFORMED": "just-service",
                    "BAD_CHARS": "svc/ac ct",
                },
            ),
            self.tmp,
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.secrets, {"TEST_TOKEN": SECRET})
        self.assertTrue(any("BAD-NAME" in w for w in result.warnings))
        self.assertTrue(any("NOT_A_STRING" in w for w in result.warnings))
        self.assertTrue(any("MALFORMED" in w for w in result.warnings))
        self.assertTrue(any("BAD_CHARS" in w for w in result.warnings))
        # The fake never saw the malformed refs.
        self.assertEqual(json.loads(argv_log.read_text()), ["mcp", "serve"])

    # -- happy path -------------------------------------------------------

    def test_relative_binary_path_runs_resolved_file(self) -> None:
        binary, argv_log, _ = write_fake(
            self.tmp, table={"svc/acct": {"value": SECRET}}
        )
        old_cwd = os.getcwd()
        old_path = os.environ.get("PATH")
        os.chdir(self.tmp)
        os.environ["PATH"] = "/usr/bin:/bin"
        try:
            result = self.source.fetch(
                self.cfg(
                    binary_path="./omaseal",
                    env={"TEST_TOKEN": "svc/acct"},
                ),
                self.tmp,
            )
        finally:
            os.chdir(old_cwd)
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
        self.assertTrue(result.ok, result.error)
        self.assertEqual(json.loads(argv_log.read_text()), ["mcp", "serve"])
        self.assertIsNotNone(result.binary_path)
        self.assertTrue(Path(str(result.binary_path)).is_absolute())
        self.assertEqual(Path(str(result.binary_path)), binary.resolve())

    def test_non_finite_timeout_falls_back(self) -> None:
        binary, _, _ = write_fake(
            self.tmp, table={"svc/acct": {"value": SECRET}}
        )
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(timeout=bad):
                result = self.source.fetch(
                    self.cfg(
                        binary_path=str(binary),
                        timeout_seconds=bad,
                        env={"TEST_TOKEN": "svc/acct"},
                    ),
                    self.tmp,
                )
                self.assertTrue(result.ok, result.error)
                self.assertEqual(result.secrets, {"TEST_TOKEN": SECRET})

    def test_rotation_warning_redacts_free_text_with_secret(self) -> None:
        binary, _, _ = write_fake(
            self.tmp,
            table={
                "svc/acct": {
                    "value": SECRET,
                    "warning": (
                        "warning: svc/acct is flagged for rotation "
                        f"(flagged 2026-01-01 by luke): old value was {SECRET}"
                    ),
                }
            },
        )
        result = self.source.fetch(
            self.cfg(
                binary_path=str(binary),
                env={"TEST_TOKEN": "svc/acct"},
            ),
            self.tmp,
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(len(result.warnings), 1)
        self.assertNotIn(SECRET, result.warnings[0])
        self.assertNotIn("old value was", result.warnings[0])
        self.assertIn("flagged for rotation", result.warnings[0])

    def test_happy_path_and_protocol_shape(self) -> None:
        binary, argv_log, env_dump = write_fake(
            self.tmp,
            table={
                "svc/acct": {
                    "value": SECRET,
                    "warning": "warning: svc/acct is flagged for rotation (flagged 2026-01-01 by luke)",
                },
                "other/default": {"value": "second-value"},
            },
        )
        result = self.source.fetch(
            self.cfg(
                binary_path=str(binary),
                env={
                    "TEST_TOKEN": "svc/acct",
                    "URI_STYLE": "omaseal://other/default",
                    "SAME_REF_AGAIN": "svc/acct",
                },
            ),
            self.tmp,
        )
        self.assertIsInstance(result, FetchResult)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(
            result.secrets,
            {
                "TEST_TOKEN": SECRET,
                "URI_STYLE": "second-value",
                "SAME_REF_AGAIN": SECRET,
            },
        )
        self.assertEqual(result.error, None)
        self.assertEqual(result.error_kind, None)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("flagged for rotation", result.warnings[0])
        self.assertNotIn(SECRET, result.warnings[0])
        # Read-only MCP invocation, never the ungated CLI `get` path.
        self.assertEqual(json.loads(argv_log.read_text()), ["mcp", "serve"])
        env_seen = json.loads(env_dump.read_text())
        self.assertEqual(env_seen["gui"], "off")

    def test_child_env_is_allowlisted(self) -> None:
        binary, _, env_dump = write_fake(
            self.tmp, table={"svc/acct": {"value": SECRET}}
        )
        old = os.environ.get("OPENAI_API_KEY")
        old_state = os.environ.get("XDG_STATE_HOME")
        os.environ["OPENAI_API_KEY"] = "parent-process-secret"
        os.environ["XDG_STATE_HOME"] = str(self.tmp / "xdg-state")
        try:
            result = self.source.fetch(
                self.cfg(binary_path=str(binary)), self.tmp
            )
        finally:
            if old is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = old
            if old_state is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old_state
        self.assertTrue(result.ok, result.error)
        keys = set(json.loads(env_dump.read_text())["keys"])
        self.assertNotIn("OPENAI_API_KEY", keys)
        self.assertNotIn("HERMES_HOME", keys)
        self.assertIn("HOME", keys)
        self.assertIn("PATH", keys)
        # OmaSeal's native store lives under XDG_STATE_HOME when set.
        self.assertIn("XDG_STATE_HOME", keys)

    def test_child_env_keeps_replica_mode(self) -> None:
        binary, _, env_dump = write_fake(
            self.tmp, table={"svc/acct": {"value": SECRET}}
        )
        old = os.environ.get("OMASEAL_REPLICA")
        os.environ["OMASEAL_REPLICA"] = "1"
        try:
            result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        finally:
            if old is None:
                os.environ.pop("OMASEAL_REPLICA", None)
            else:
                os.environ["OMASEAL_REPLICA"] = old
        self.assertTrue(result.ok, result.error)
        self.assertIn("OMASEAL_REPLICA", json.loads(env_dump.read_text())["keys"])

    # -- fail closed on OmaSeal policy errors ------------------------------

    def test_agent_locked_fails_closed(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="locked")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.AUTH_FAILED)
        self.assertEqual(result.secrets, {})
        self.assertIn("agent_locked", result.error or "")
        self.assertNotIn(SECRET, result.error or "")

    def test_store_locked_maps_to_auth_failed(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="store_locked")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.AUTH_FAILED)
        self.assertEqual(result.secrets, {})
        self.assertIn("store locked", result.error or "")
        self.assertIn("agent unlock", self.source.remediation(result.error_kind, {}))

    def test_session_unreachable_maps_to_auth_failed(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="unreachable")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.AUTH_FAILED)
        self.assertEqual(result.secrets, {})
        self.assertIn("session_unreachable", result.error or "")
        self.assertIn("XDG_RUNTIME_DIR", result.error or "")

    def test_unlock_pending_maps_to_auth_failed(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="pending")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.AUTH_FAILED)
        self.assertEqual(result.secrets, {})
        self.assertIn("unlock_pending", result.error or "")

    def test_manifest_denied_fails_closed(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="denied")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.AUTH_FAILED)
        self.assertEqual(result.secrets, {})
        self.assertIn("manifest_denied", result.error or "")

    def test_one_bad_ref_fails_whole_source(self) -> None:
        binary, _, _ = write_fake(self.tmp, table={"svc/acct": {"value": SECRET}})
        result = self.source.fetch(
            self.cfg(
                binary_path=str(binary),
                env={"GOOD": "svc/acct", "MISSING": "svc/missing"},
            ),
            self.tmp,
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.EMPTY_VALUE)
        self.assertEqual(result.secrets, {})
        self.assertIn("not_found", result.error or "")

    def test_empty_value_is_an_error(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="empty")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.EMPTY_VALUE)
        self.assertEqual(result.secrets, {})

    def test_timeout_kills_child(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="hang")
        started = time.monotonic()
        result = self.source.fetch(
            self.cfg(binary_path=str(binary), timeout_seconds=0.5), self.tmp
        )
        elapsed = time.monotonic() - started
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.TIMEOUT)
        self.assertEqual(result.secrets, {})
        self.assertLess(elapsed, 8.0)

    def test_non_json_output_fails_without_echoing_stdout(self) -> None:
        marker = "SECRET_STDOUT_MARKER_7d1"
        binary, _, _ = write_fake(self.tmp, mode="garbage", leak=marker)
        with self.assertLogs(level="DEBUG") as captured:
            logging.getLogger().debug("sentinel")
            result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.INTERNAL)
        self.assertEqual(result.secrets, {})
        self.assertNotIn(marker, result.error or "")
        for record in captured.records:
            self.assertNotIn(marker, record.getMessage())

    def test_crash_reports_exit_status(self) -> None:
        binary, _, _ = write_fake(self.tmp, mode="crash")
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.INTERNAL)
        self.assertIn("status 3", result.error or "")

    def test_configured_binary_path_must_be_executable(self) -> None:
        binary, _, _ = write_fake(self.tmp)
        binary.chmod(0o644)
        result = self.source.fetch(self.cfg(binary_path=str(binary)), self.tmp)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, ErrorKind.BINARY_MISSING)

    def test_remediation_is_specific(self) -> None:
        self.assertIn("omaseal agent unlock", self.source.remediation(ErrorKind.AUTH_FAILED, {}))
        self.assertIn("binary_path", self.source.remediation(ErrorKind.BINARY_MISSING, {}))
        self.assertIn("secrets.omaseal.env", self.source.remediation(ErrorKind.NOT_CONFIGURED, {}))
        self.assertIn("timeout_seconds", self.source.remediation(ErrorKind.TIMEOUT, {}))


try:
    from agent.secret_sources import registry as hermes_registry
    from hermes_cli.plugins import PluginManager
except Exception:  # pragma: no cover - only when hermes-agent is not importable
    hermes_registry = None  # type: ignore[assignment]
    PluginManager = None  # type: ignore[assignment,misc]


@unittest.skipUnless(hermes_registry is not None, "hermes-agent is not importable")
class HermesIntegrationTest(unittest.TestCase):
    """Load the plugin through Hermes' own discovery and apply machinery."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "hermes_home"
        self.plugin_dst = self.home / "plugins" / "omaseal"
        shutil.copytree(
            PLUGIN_DIR,
            self.plugin_dst,
            ignore=shutil.ignore_patterns("tests", "__pycache__"),
        )
        self.binary, self.argv_log, _ = write_fake(
            self.tmp,
            table={
                "svc/acct": {
                    "value": SECRET,
                    "warning": "warning: svc/acct is flagged for rotation",
                }
            },
        )
        (self.home / "config.yaml").write_text(
            textwrap.dedent(
                f"""\
                plugins:
                  enabled:
                    - omaseal
                secrets:
                  omaseal:
                    enabled: true
                    env:
                      OMASEAL_HERMES_TEST_TOKEN: omaseal://svc/acct
                    binary_path: "{self.binary}"
                """
            ),
            encoding="utf-8",
        )
        self._old_home = os.environ.get("HERMES_HOME")
        os.environ["HERMES_HOME"] = str(self.home)
        hermes_registry._reset_registry_for_tests()

    def tearDown(self) -> None:
        hermes_registry._reset_registry_for_tests()
        if self._old_home is None:
            os.environ.pop("HERMES_HOME", None)
        else:
            os.environ["HERMES_HOME"] = self._old_home
        self._tmp.cleanup()

    def test_discovery_registers_and_apply_all_injects(self) -> None:
        from hermes_constants import hermes_home_key

        home_key = Path(hermes_home_key(self.home))
        manager = PluginManager(scope_key=str(home_key))
        manager.discover_and_load(force=True)

        sources = hermes_registry.list_plugin_sources()
        names = [s.name for s in sources]
        self.assertIn("omaseal", names, f"plugin sources: {names}")

        env: dict[str, str] = {}
        report = hermes_registry.apply_all(
            {
                "omaseal": {
                    "enabled": True,
                    "env": {"OMASEAL_HERMES_TEST_TOKEN": "omaseal://svc/acct"},
                    "binary_path": str(self.binary),
                }
            },
            home_key,
            environ=env,
        )
        self.assertEqual(env.get("OMASEAL_HERMES_TEST_TOKEN"), SECRET)
        self.assertTrue(report.applied_any)
        for source_report in report.sources:
            self.assertIsNone(source_report.result.error)
            for warning in source_report.result.warnings:
                self.assertNotIn(SECRET, warning)
        self.assertEqual(
            json.loads(self.argv_log.read_text()), ["mcp", "serve"]
        )

    def test_apply_all_fails_closed_when_locked(self) -> None:
        from hermes_constants import hermes_home_key

        home_key = Path(hermes_home_key(self.home))
        locked_binary, _, _ = write_fake(
            self.tmp, mode="locked", name="omaseal-locked"
        )
        manager = PluginManager(scope_key=str(home_key))
        manager.discover_and_load(force=True)

        env: dict[str, str] = {}
        hermes_registry.apply_all(
            {
                "omaseal": {
                    "enabled": True,
                    "env": {"OMASEAL_HERMES_TEST_TOKEN": "omaseal://svc/acct"},
                    "binary_path": str(locked_binary),
                }
            },
            home_key,
            environ=env,
        )
        self.assertNotIn("OMASEAL_HERMES_TEST_TOKEN", env)


if __name__ == "__main__":
    unittest.main()
