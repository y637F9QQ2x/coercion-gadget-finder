"""Binary Ninja glue: logging, the report window, and loading the supplied interface data.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.

Coercion Gadget Finder is a ``bn_analysis`` plugin: it consumes structured
analysis data the user supplies in the documented JSON input schema (per opnum,
the parameters with their NDR descriptors, the forward-reach to each sink, and
the impersonation state at the sink), it does not parse the binary's bytes
itself. This adapter therefore only reads that JSON (from a file the user picks
or from a view-metadata key the user's own tooling writes), hands it to the pure
core, and shows or writes the result; the core makes every decision.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional, Tuple

import binaryninja

from .core.errors import ParseError

__all__ = [
    "LOGGER_NAME",
    "METADATA_KEY",
    "interface_from_metadata",
    "load_interface_file",
    "log",
    "read_interface_metadata",
    "show_message",
    "show_report",
    "ui_enabled",
    "write_json",
]

LOGGER_NAME = "Coercion Gadget Finder"
#: View-metadata key the user's own tooling may write the interface data under.
METADATA_KEY = "coercion_gadget_finder.interface"
#: Hard cap on the size of an interface JSON file the plugin will read (16 MiB).
MAX_FILE_BYTES = 16 * 1024 * 1024


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the plugin's logger name."""
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    """Whether a Binary Ninja UI is present (False headless or when the probe fails)."""
    check = getattr(binaryninja, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    """Show a message box in the UI (a no-op headless, where the text was already logged)."""
    if not ui_enabled():
        return
    if error:
        icon = binaryninja.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = binaryninja.MessageBoxIcon.WarningIcon
    else:
        icon = binaryninja.MessageBoxIcon.InformationIcon
    binaryninja.show_message_box(title, text, binaryninja.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show a Markdown report (falls back to the log when no view/UI is available)."""
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if ui_enabled() and callable(shower):
        shower(title, markdown, plaintext)
    else:
        log("info", plaintext)


def _coerce_json(raw: str, where: str) -> Any:
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ParseError(f"{where} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ParseError(f"{where} must be a JSON object describing one RPC interface")
    return data


def load_interface_file(path: str) -> Any:
    """Read and JSON-decode an exported interface description from ``path``.

    Raises :class:`~coercion_gadget_finder.core.errors.ParseError` when the file
    is missing, too large, not valid JSON, or not a JSON object.
    """
    target = Path(path)
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise ParseError(f"could not read {path}: {exc}") from exc
    if size > MAX_FILE_BYTES:
        raise ParseError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    try:
        raw = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ParseError(f"could not read {path}: {exc}") from exc
    return _coerce_json(raw, path)


def read_interface_metadata(bv: Any, key: str = METADATA_KEY) -> Tuple[Optional[Any], Optional[str]]:
    """Read the interface data a view stores under ``key``.

    Returns ``(data, None)`` when readable, ``(None, None)`` when nothing is
    stored, and ``(None, reason)`` when data is present but unreadable (a failed
    read, undecodable bytes, invalid JSON, or a value of the wrong type). Every
    unreadable case is also logged at warn level, naming the key.
    """
    getter = getattr(bv, "query_metadata", None) if bv is not None else None
    if not callable(getter):
        return None, None
    try:
        value = getter(key)
    except KeyError:  # nothing stored under the key
        return None, None
    except Exception as exc:  # any backend failure is a failed read, not absence
        return _unreadable(key, f"could not read the metadata: {exc}")
    if isinstance(value, (bytes, bytearray)):  # raw metadata comes back as bytes
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError as exc:
            return _unreadable(key, f"not valid UTF-8: {exc}")
    if isinstance(value, str):
        try:
            return _coerce_json(value, f"metadata {key}"), None
        except ParseError as exc:
            return _unreadable(key, str(exc))
    if isinstance(value, dict):
        return value, None
    return _unreadable(key, f"expected a JSON object, found {type(value).__name__}")


def _unreadable(key: str, reason: str) -> Tuple[None, str]:
    log("warn", f"interface data under {key} is unreadable: {reason}")
    return None, reason


def interface_from_metadata(bv: Any, key: str = METADATA_KEY) -> Optional[Any]:
    """The interface data a view stores under ``key`` (None when absent or unreadable).

    An unreadable value is logged at warn level; use
    :func:`read_interface_metadata` to tell it apart from absent data.
    """
    return read_interface_metadata(bv, key)[0]


def write_json(path: str, text: str) -> None:
    """Write ``text`` to ``path`` as UTF-8 (the caller renders the JSON).

    Raises :class:`~coercion_gadget_finder.core.errors.ParseError` naming the
    path and the reason when the file cannot be written (a read-only folder, a
    locked file), so the command's message box says what went wrong.
    """
    try:
        Path(path).write_text(text, encoding="utf-8")
    except OSError as exc:
        raise ParseError(f"could not write {path}: {exc}") from exc
