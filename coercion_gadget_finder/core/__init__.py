"""Pure-Python core of Coercion Gadget Finder (no Binary Ninja, no I/O, stdlib only).

The public surface is :func:`coercion_gadget_finder` (the orchestrator entry
point) and :func:`analyze_interface` (which returns the structured
:class:`~coercion_gadget_finder.core.model.Report`).
"""

from __future__ import annotations

from .errors import CoercionError, LimitError, ParseError
from .gadget import analyze_interface
from .model import (
    DEFAULT_LIMITS,
    Impersonation,
    Limits,
    OpnumRow,
    ParamCategory,
    ParamInfo,
    ReachInfo,
    Report,
    SinkKind,
    Verdict,
)
from .report import coercion_gadget_finder, markdown_report, plaintext_report, report_to_dict

__all__ = [
    "DEFAULT_LIMITS",
    "CoercionError",
    "Impersonation",
    "LimitError",
    "Limits",
    "OpnumRow",
    "ParamCategory",
    "ParamInfo",
    "ParseError",
    "ReachInfo",
    "Report",
    "SinkKind",
    "Verdict",
    "analyze_interface",
    "coercion_gadget_finder",
    "markdown_report",
    "plaintext_report",
    "report_to_dict",
]
