"""Plugin registration (settings and commands) and the command implementations.

``register`` is idempotent; the package entry point calls it once when Binary
Ninja loads the plugin. Every command loads the exported interface data (from a
file or from view metadata), runs the pure core, and shows or writes the
coercion-gadget report. Analysis is bounded and fast, so it runs inline.
"""

from __future__ import annotations

import functools
import json
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

import binaryninja

from . import bn_adapter as adapter
from .core import analyze_interface
from .core.errors import ParseError
from .core.report import markdown_report, plaintext_report, report_to_dict

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "Options", "register"]

TITLE = "Coercion Gadget Finder"
MENU = "Coercion Gadget Finder\\"
SETTINGS_GROUP = "coercion_gadget_finder"

_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("coercion_gadget_finder.showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report window after an analysis command.",
    }),
    ("coercion_gadget_finder.includeNonGadgets", {
        "title": "Include non-gadget opnums",
        "type": "boolean",
        "default": False,
        "description": ("List every opnum in the report, including those with no path-bearing parameter reaching a "
                        "UNC-capable sink."),
    }),
    ("coercion_gadget_finder.treatUnknownImpersonationAsSelf", {
        "title": "Treat unconfirmed impersonation as reverted to self",
        "type": "boolean",
        "default": False,
        "description": ("Conservative triage: when the impersonation state at a reached sink is unconfirmed, read it "
                        "as reverted to self (the dangerous confused-deputy case) instead of unknown."),
    }),
)
_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}


@dataclass(frozen=True)
class Options:
    show_report: bool = True
    include_non_gadgets: bool = False
    treat_unknown_as_self: bool = False

    @classmethod
    def from_settings(cls) -> "Options":
        def read(key: str) -> bool:
            try:
                settings = binaryninja.Settings()
                if not settings.contains(key):
                    return bool(_DEFAULTS[key])
                return bool(settings.get_bool(key))
            except Exception:  # settings backend trouble: fall back to the default
                return bool(_DEFAULTS[key])

        return cls(
            show_report=read("coercion_gadget_finder.showReport"),
            include_non_gadgets=read("coercion_gadget_finder.includeNonGadgets"),
            treat_unknown_as_self=read("coercion_gadget_finder.treatUnknownImpersonationAsSelf"),
        )


def _register_settings() -> None:
    settings = binaryninja.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except ParseError as exc:
            adapter.log("error", f"{action.__name__}: {exc}")
            adapter.show_message(TITLE, str(exc), error=True)
            return None
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _title_for(bv: Any) -> str:
    name = ""
    try:
        name = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    except Exception:
        name = ""
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    return f"{TITLE}: {leaf}" if leaf else TITLE


def _report(bv: Any, interface: Any, options: Options) -> dict:
    report = analyze_interface(interface, treat_unknown_as_self=options.treat_unknown_as_self)
    title = _title_for(bv)
    summary = (f"{len(report.gadgets)} coercion gadget(s) in {len(report.rows)} opnum(s) "
               f"of {report.interface or 'the interface'}")
    adapter.log("info", summary)
    if options.show_report:
        adapter.show_report(bv, title,
                            markdown_report(report, title, include_non_gadgets=options.include_non_gadgets),
                            plaintext_report(report, title, include_non_gadgets=options.include_non_gadgets))
    else:
        adapter.show_message(TITLE, summary)
    return report_to_dict(report)


def cmd_analyze_file(bv: Any) -> Optional[dict]:
    """Pick an exported interface JSON file and report its coercion gadgets."""
    path = binaryninja.get_open_filename_input("Exported RPC interface analysis (JSON)", "*.json")
    if not path:
        return None
    interface = adapter.load_interface_file(_decode_path(path))
    return _report(bv, interface, Options.from_settings())


def cmd_analyze_metadata(bv: Any) -> Optional[dict]:
    """Report the coercion gadgets of the interface data stored in this view's metadata."""
    interface = adapter.interface_from_metadata(bv)
    if interface is None:
        adapter.show_message(TITLE, f"This view stores no interface data under {adapter.METADATA_KEY}.",
                             warning=True)
        adapter.log("warn", f"no interface data under {adapter.METADATA_KEY}")
        return None
    return _report(bv, interface, Options.from_settings())


def cmd_export_json(bv: Any) -> Optional[str]:
    """Pick an interface JSON file and write the full coercion-gadget report as JSON."""
    source = binaryninja.get_open_filename_input("Exported RPC interface analysis (JSON)", "*.json")
    if not source:
        return None
    interface = adapter.load_interface_file(_decode_path(source))
    options = Options.from_settings()
    report = analyze_interface(interface, treat_unknown_as_self=options.treat_unknown_as_self)
    destination = binaryninja.get_save_filename_input("Write the coercion-gadget report to", "*.json",
                                                      "coercion-gadgets.json")
    if not destination:
        return None
    text = json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"
    out = _decode_path(destination)
    adapter.write_json(out, text)
    adapter.log("info", f"wrote the coercion-gadget report ({len(report.gadgets)} gadgets) to {out}")
    adapter.show_message(TITLE, f"Wrote {len(report.gadgets)} coercion gadget(s) to {out}.")
    return out


def _decode_path(value: Any) -> str:
    """Binary Ninja returns a filename as str or bytes; normalize to str."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


#: ``(context, menu path, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Analyze RPC Interface for Coercion Gadgets...",
     "Load an exported RPC interface (JSON) and report its coercion gadgets", cmd_analyze_file, _valid_view),
    ("view", MENU + "Analyze Coercion Gadgets from View Metadata",
     "Report coercion gadgets for interface data stored in this view's metadata", cmd_analyze_metadata, _valid_view),
    ("view", MENU + "Export Coercion Gadget Report...",
     "Write the full coercion-gadget report for an exported interface as JSON", cmd_export_json, _valid_view),
)


def _register_commands() -> None:
    for _context, name, description, action, is_valid in COMMANDS:
        binaryninja.PluginCommand.register(name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    _register_commands()
    return True
