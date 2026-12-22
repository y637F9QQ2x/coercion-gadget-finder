"""Render a :class:`.model.Report` as JSON (for the orchestrator) and Markdown (for the UI).

:func:`coercion_gadget_finder` is the single entry point the orchestrator wraps:
it takes the supplied Binary Ninja analysis data for one interface and returns a
plain JSON-serializable dict of coercion-gadget rows. No bytes are parsed; the
function is pure composition over the facts the caller supplies.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List

from .gadget import analyze_interface
from .model import DEFAULT_LIMITS, Limits, OpnumRow, ReachInfo, Report, Verdict

__all__ = ["coercion_gadget_finder", "markdown_report", "report_to_dict", "plaintext_report"]

_VERDICT_LABEL = MappingProxyType({
    Verdict.COERCION_GADGET: "COERCION GADGET",
    Verdict.LIKELY_GADGET: "likely gadget",
    Verdict.CALLER_CONTEXT: "caller-context",
    Verdict.PATH_STRIPPED: "path stripped",
    Verdict.UNRESOLVED: "unresolved",
    Verdict.NO_GADGET: "no gadget",
})


def _edge_to_dict(edge: ReachInfo) -> Dict[str, Any]:
    return {
        "param": edge.param,
        "sink": edge.sink,
        "sink_kind": edge.sink_kind.value,
        "unc_capable": edge.unc_capable,
        "strips_remote_path": edge.strips_remote_path,
        "impersonation": edge.impersonation.value,
    }


def _row_to_dict(row: OpnumRow) -> Dict[str, Any]:
    return {
        "opnum": row.opnum,
        "name": row.name,
        "verdict": row.verdict.value,
        "score": row.score,
        "is_gadget": row.is_gadget,
        "impersonation": row.impersonation.value,
        "strips_remote_path": row.strips_remote_path,
        "path_params": list(row.path_params),
        "handle_params": list(row.handle_params),
        "params": [
            {
                "name": param.name,
                "ndr_kind": param.ndr_kind,
                "category": param.category.value,
                "path_bearing": param.path_bearing,
                "system_handle": param.system_handle,
            }
            for param in row.params
        ],
        "coercion_edges": [_edge_to_dict(edge) for edge in row.coercion_edges],
        "stripped_edges": [_edge_to_dict(edge) for edge in row.stripped_edges],
        "other_reaches": [_edge_to_dict(edge) for edge in row.other_reaches],
        "reasons": list(row.reasons),
    }


def report_to_dict(report: Report) -> Dict[str, Any]:
    """The full report as a JSON-serializable dict."""
    rows = [_row_to_dict(row) for row in report.rows]
    counts: Dict[str, int] = {verdict.value: 0 for verdict in Verdict}
    for row in report.rows:
        counts[row.verdict.value] += 1
    return {
        "interface": report.interface,
        "uuid": report.uuid,
        "opnums_seen": report.opnums_seen,
        "opnums_analyzed": len(report.rows),
        "truncated": report.truncated,
        "warnings": list(report.warnings),
        "counts": counts,
        "gadget_opnums": [row.opnum for row in report.gadgets],
        "rows": rows,
    }


def coercion_gadget_finder(interface: Any, *, limits: Limits = DEFAULT_LIMITS,
                           treat_unknown_as_self: bool = False) -> Dict[str, Any]:
    """Analyze one RPC interface's supplied Binary Ninja data and return coercion-gadget rows.

    This is the orchestrator tool entry point (requirement ``bn_analysis``: the
    caller supplies the per-opnum parameters, forward-reach and impersonation
    state). Returns a JSON-serializable dict; raises :class:`.errors.ParseError`
    on malformed input.
    """
    report = analyze_interface(interface, limits=limits, treat_unknown_as_self=treat_unknown_as_self)
    return report_to_dict(report)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def markdown_report(report: Report, title: str, *, include_non_gadgets: bool = False) -> str:
    """A Markdown table of the coercion-gadget rows, gadgets first."""
    lines: List[str] = [f"# {_escape(title)}", ""]
    meta = _escape(report.interface) if report.interface else "(unnamed interface)"
    if report.uuid:
        meta += f"  `{_escape(report.uuid).replace('`', chr(39))}`"
    lines.append(meta)
    lines.append("")
    lines.append(f"Analyzed {len(report.rows)} opnum(s); {len(report.gadgets)} coercion gadget(s).")
    if report.truncated:
        lines.append("")
        lines.append(f"Note: input truncated; at least {report.opnums_seen} opnums were present.")
    for warning in report.warnings:
        lines.append(f"- Warning: {_escape(warning)}")
    lines.append("")
    shown = _ordered(report, include_non_gadgets)
    if not shown:
        lines.append("No coercion gadgets found.")
        return "\n".join(lines) + "\n"
    lines.append("| Opnum | Name | Verdict | Score | Impersonation | Path params | Sinks |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for row in shown:
        sinks = ", ".join(sorted({edge.sink or edge.sink_kind.value
                                  for edge in row.coercion_edges + row.stripped_edges})) or "-"
        params = ", ".join(row.path_params) or "-"
        lines.append(
            f"| {row.opnum} | {_escape(row.name or '-')} | {_VERDICT_LABEL[row.verdict]} | {row.score} "
            f"| {row.impersonation.value} | {_escape(params)} | {_escape(sinks)} |"
        )
    return "\n".join(lines) + "\n"


def plaintext_report(report: Report, title: str, *, include_non_gadgets: bool = False) -> str:
    """A plain-text rendering of the rows (shown beside the Markdown in the UI)."""
    lines: List[str] = [title, ""]
    shown = _ordered(report, include_non_gadgets)
    if not shown:
        lines.append("No coercion gadgets found.")
    for row in shown:
        header = f"opnum {row.opnum} {row.name or ''}".rstrip()
        lines.append(f"{header}: {_VERDICT_LABEL[row.verdict]} (score {row.score}, {row.impersonation.value})")
        for reason in row.reasons:
            lines.append(f"    - {reason}")
    for warning in report.warnings:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"


def _ordered(report: Report, include_non_gadgets: bool) -> List[OpnumRow]:
    rows = list(report.rows)
    if not include_non_gadgets:
        rows = [row for row in rows if row.verdict is not Verdict.NO_GADGET]
    rows.sort(key=lambda row: (-row.score, row.opnum))
    return rows
