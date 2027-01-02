"""The parts of agent.secret_sources.base that the OmaSeal plugin uses."""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

SECRET_SOURCE_API_VERSION = 1


class ErrorKind(enum.Enum):
    AUTH_EXPIRED = "auth_expired"
    AUTH_FAILED = "auth_failed"
    BINARY_MISSING = "binary_missing"
    EMPTY_VALUE = "empty_value"
    INTERNAL = "internal"
    NOT_CONFIGURED = "not_configured"
    REF_INVALID = "ref_invalid"
    TIMEOUT = "timeout"


@dataclass
class FetchResult:
    secrets: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    error: Optional[str] = None
    error_kind: Optional[ErrorKind] = None
    binary_path: Optional[Path] = None

    @property
    def ok(self) -> bool:
        return self.error is None


class SecretSource:
    def is_enabled(self, cfg: dict) -> bool:
        return bool(isinstance(cfg, dict) and cfg.get("enabled"))

    def remediation(self, kind, cfg: dict) -> str:
        return ""


def is_valid_env_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name))


def scrub_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text)
