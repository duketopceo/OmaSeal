"""Hermes plugin entry point for the OmaSeal secret source.

Hermes loads this package from ``~/.hermes/plugins/omaseal`` and calls
``register(ctx)``. Only the read-only secret source is registered: no
tools, hooks, slash commands, or write paths.
"""

from __future__ import annotations

from .omaseal_source import OmasealSource


def register(ctx) -> None:
    """Register the OmaSeal secret source on the plugin context."""
    ctx.register_secret_source(OmasealSource())
