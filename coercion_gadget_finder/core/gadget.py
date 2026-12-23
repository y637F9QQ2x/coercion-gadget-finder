"""Compose parameters, forward-reach and impersonation state into a coercion-gadget verdict.

This is the higher-order analysis the plugin adds over generic dataflow facts
the caller supplies in the documented input schema: for every opnum it correlates the
path-bearing parameters (:mod:`.params`), the sinks they reach
(:mod:`.reach`) and the impersonation state at each sink (:mod:`.state`), and
emits one named coercion-gadget row (:class:`.model.OpnumRow`). The composition,
and the forced-authentication / confused-deputy verdict it produces, is the
research artifact; the three inputs are facts the caller supplies.

The analysis is detection only: it names vulnerable surfaces and emits no
exploit, payload or coercion request.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from .coerce import bounded_text, fold_text, opt_int
from .errors import LimitError, ParseError
from .model import (
    DEFAULT_LIMITS,
    Impersonation,
    Limits,
    OpnumRow,
    ParamInfo,
    ReachInfo,
    Report,
    SinkKind,
    Verdict,
)
from .params import classify_param
from .reach import classify_sink, is_unc_capable
from .state import effective_impersonation, parse_impersonation, rank

__all__ = ["analyze_interface"]

_SCORE = MappingProxyType({
    Verdict.COERCION_GADGET: 90,
    Verdict.LIKELY_GADGET: 60,
    Verdict.CALLER_CONTEXT: 30,
    Verdict.PATH_STRIPPED: 10,
    Verdict.UNRESOLVED: 5,
    Verdict.NO_GADGET: 0,
})


def _require_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ParseError(f"{where} must be an object", where=where)
    return value


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y", "on")
    if isinstance(value, (int, float)):
        return bool(value)
    return False


def _sequence(value: Any, where: str) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or isinstance(value, Mapping):
        raise ParseError(f"{where} must be a list", where=where)
    if not isinstance(value, Sequence):
        raise ParseError(f"{where} must be a list", where=where)
    return value


def _classify_params(raw_params: Sequence[Any], limits: Limits, where: str) -> Tuple[ParamInfo, ...]:
    if len(raw_params) > limits.max_params:
        raise LimitError(f"more than {limits.max_params} parameters", where=where)
    params: List[ParamInfo] = []
    for index, entry in enumerate(raw_params):
        item = _require_mapping(entry, f"{where} param {index}")
        params.append(classify_param(item.get("name"), item.get("ndr_kind"), limits.max_name_len))
    return tuple(params)


#: How an edge's ``param`` text resolved, when it was not an exact match.
_CASE, _SHARED, _AMBIGUOUS, _UNMATCHED = "case", "shared", "ambiguous", "unmatched"


def _resolve_param(param_name: str, params_by_name: Mapping[str, ParamInfo],
                   folded: Mapping[str, Tuple[str, ...]]) -> Tuple[Optional[ParamInfo], Tuple[str, ...], str]:
    """The parameter an edge names: an exact match first, then a case-insensitive one.

    Returns ``(param, candidates, how)``: ``how`` is ``""`` for an exact match,
    ``_CASE`` for a unique case-insensitive match, ``_SHARED`` when several
    parameters match ignoring case and all of them are classified alike (the
    first one is used), ``_AMBIGUOUS`` when they are classified differently and
    ``_UNMATCHED`` when none matches; the last two resolve to None (the edge is
    then not path-bearing). ``candidates`` are the parameter names the text matched.
    """
    if param_name in params_by_name:
        return params_by_name[param_name], (param_name,), ""
    matches = folded.get(param_name.lower(), ())
    if len(matches) == 1:
        return params_by_name[matches[0]], matches, _CASE
    if matches:
        first = params_by_name[matches[0]]
        if all(params_by_name[name].path_bearing == first.path_bearing for name in matches):
            return first, matches, _SHARED
        return None, matches, _AMBIGUOUS
    return None, (), _UNMATCHED


def _edge_warning(label: str, how: str, index: int, param_name: str, candidates: Tuple[str, ...]) -> str:
    """The warning for one edge whose ``param`` was not an exact match."""
    head = f"{label} forward_reach[{index}]: param {_describe_value(param_name)}"
    if how == _CASE:
        return f"{head} matched parameter {_describe_value(candidates[0])} ignoring case"
    if how == _SHARED:
        return (f"{head} matches several parameters ignoring case, all classified alike; "
                f"the edge uses parameter {_describe_value(candidates[0])}")
    if how == _AMBIGUOUS:
        return f"{head} matches several parameters ignoring case; the edge is treated as not path-bearing"
    return f"{head} names no parameter of this opnum; the edge is treated as not path-bearing"


_SUMMARY = MappingProxyType({
    _CASE: "matched a parameter only ignoring case",
    _SHARED: "match several parameters ignoring case, all classified alike; each edge uses the first one",
    _AMBIGUOUS: "match several parameters ignoring case; those edges are treated as not path-bearing",
    _UNMATCHED: "name no parameter of this opnum; those edges are treated as not path-bearing",
})


def _mismatch_warnings(label: str, found: Mapping[str, List[Tuple[int, str, Tuple[str, ...]]]],
                       warnings: List[str]) -> None:
    """At most one warning per mismatch category per opnum, with the exact edge count.

    A single edge keeps its detailed per-edge warning; several edges are
    summarized with their count and the first :data:`_REASON_NAMES` distinct
    param names, so the warning count is bounded by the opnum count.
    """
    for how in (_CASE, _SHARED, _AMBIGUOUS, _UNMATCHED):
        entries = found.get(how)
        if not entries:
            continue
        if len(entries) == 1:
            index, param_name, candidates = entries[0]
            warnings.append(_edge_warning(label, how, index, param_name, candidates))
            continue
        if how == _SHARED:
            # Several parameters matched: name the one each edge was resolved to.
            names = list(dict.fromkeys(f"{_describe_value(param_name)} -> {_describe_value(candidates[0])}"
                                       for _, param_name, candidates in entries))
        else:
            names = list(dict.fromkeys(_describe_value(param_name) for _, param_name, _ in entries))
        warnings.append(f"{label}: {len(entries)} forward-reach params {_SUMMARY[how]}: {_name_list(names)}")


@dataclass(frozen=True)
class _EdgeFacts:
    """Per-opnum facts about the edges, for the no-gadget reasons."""

    covered: FrozenSet[str]
    unresolved: Tuple[str, ...]
    declared_kind: Tuple[bool, ...]


def _reach_edges(raw_reach: Sequence[Any], params_by_name: Mapping[str, ParamInfo], limits: Limits,
                 where: str, label: str,
                 warnings: List[str]) -> Tuple[Tuple[ReachInfo, ...], _EdgeFacts]:
    """The classified edges and the facts the no-gadget reasons need.

    ``covered`` holds every parameter name an edge resolved to or matched
    ambiguously, ``unresolved`` the (render-safe, distinct) param texts that did
    not resolve to a parameter, and ``declared_kind`` per edge whether it carried
    a ``sink_kind`` naming a known family.
    """
    if len(raw_reach) > limits.max_reaches:
        raise LimitError(f"more than {limits.max_reaches} forward-reach edges", where=where)
    folded_lists: Dict[str, List[str]] = {}
    for known in params_by_name:
        folded_lists.setdefault(known.lower(), []).append(known)
    folded = {key: tuple(value) for key, value in folded_lists.items()}
    edges: List[ReachInfo] = []
    covered: set = set()
    unresolved: Dict[str, None] = {}
    declared_kind: List[bool] = []
    found: Dict[str, List[Tuple[int, str, Tuple[str, ...]]]] = {}
    for index, entry in enumerate(raw_reach):
        item = _require_mapping(entry, f"{where} forward_reach {index}")
        param_name = bounded_text(item.get("param"), limits.max_name_len, f"{where} forward_reach {index}")
        sink = bounded_text(item.get("sink"), limits.max_name_len, f"{where} forward_reach {index}")
        raw_kind = item.get("sink_kind")
        kind = classify_sink(sink, raw_kind)
        declared_kind.append(raw_kind is not None and fold_text(raw_kind).strip().lower() == kind.value)
        strips = _as_bool(item.get("strips_remote_path"))
        reach_imp = parse_impersonation(item.get("impersonation")) if "impersonation" in item else None
        param, candidates, how = _resolve_param(param_name, params_by_name, folded)
        if how:
            found.setdefault(how, []).append((index, param_name, candidates))
        covered.update(candidates)
        if param is None:
            unresolved[_describe_value(param_name)] = None
        path_bearing = param is not None and param.path_bearing
        edges.append(ReachInfo(
            param=param_name,
            sink=sink,
            sink_kind=kind,
            unc_capable=is_unc_capable(kind) and not strips,
            strips_remote_path=strips,
            impersonation=reach_imp if reach_imp is not None else Impersonation.UNKNOWN,
            path_bearing=path_bearing,
        ))
    _mismatch_warnings(label, found, warnings)
    return tuple(edges), _EdgeFacts(covered=frozenset(covered), unresolved=tuple(unresolved),
                                    declared_kind=tuple(declared_kind))


#: Names listed in one reason before the rest is summarized as "and N more".
_REASON_NAMES = 16


def _name_list(names: Sequence[str]) -> str:
    shown = ", ".join(names[:_REASON_NAMES])
    if len(names) > _REASON_NAMES:
        shown += f" and {len(names) - _REASON_NAMES} more"
    return shown


def _verdict_for(impersonation: Impersonation) -> Verdict:
    if impersonation is Impersonation.SELF:
        return Verdict.COERCION_GADGET
    if impersonation is Impersonation.CLIENT:
        return Verdict.CALLER_CONTEXT
    return Verdict.LIKELY_GADGET


def _describe_value(value: Any) -> str:
    """A short, render-safe description of a rejected scalar for a warning."""
    if isinstance(value, str):
        return repr(value[:64] + "...") if len(value) > 64 else repr(value)
    if isinstance(value, (bool, float)):
        return repr(value)
    return type(value).__name__


def _undecided_reasons(path_params: Sequence[str], edges: Sequence[ReachInfo], facts: _EdgeFacts) -> List[str]:
    """Extra reasons for a no-gadget row whose negative rests on missing input, not on a confirmed sink."""
    reasons: List[str] = []
    unreached = list(dict.fromkeys(name for name in path_params if name not in facts.covered))
    if unreached:
        reasons.append(f"no forward-reach edge was supplied for path parameter(s) {_name_list(unreached)}; "
                       "their sinks are undecided")
    if facts.unresolved:
        reasons.append(f"forward-reach edge param(s) {_name_list(facts.unresolved)} did not resolve to a unique "
                       "parameter; their edges are treated as not path-bearing")
    unknown_sinks: Dict[str, None] = {}
    declared_other: Dict[str, None] = {}
    for edge, declared in zip(edges, facts.declared_kind):
        if edge.path_bearing and edge.sink_kind is SinkKind.OTHER:
            (declared_other if declared else unknown_sinks)[edge.sink or "(unnamed sink)"] = None
    if unknown_sinks:
        reasons.append("sink(s) not in the built-in table, so not treated as UNC-capable: "
                       f"{_name_list(list(unknown_sinks))}; declare sink_kind to classify them")
    if declared_other:
        reasons.append(f"sink(s) with declared sink_kind other, so not treated as UNC-capable: "
                       f"{_name_list(list(declared_other))}")
    return reasons


def _analyze_opnum(entry: Mapping[str, Any], index: int, limits: Limits,
                   opnum_default: Impersonation, treat_unknown_as_self: bool,
                   warnings: List[str]) -> OpnumRow:
    where = f"opnum {index}"
    raw_opnum = entry.get("opnum")
    opnum = opt_int(raw_opnum, limits.max_name_len, where)
    if opnum is None or opnum < 0:
        if raw_opnum is not None:
            warnings.append(f"opnums[{index}]: opnum value {_describe_value(raw_opnum) if opnum is None else opnum} "
                            f"is not a non-negative integer; using index {index}")
        opnum = index
    name = bounded_text(entry.get("name"), limits.max_name_len, where)
    params = _classify_params(_sequence(entry.get("params"), f"{where} params"), limits, where)
    params_by_name = {param.name: param for param in params}
    if len(params_by_name) != len(params):
        seen_names: Dict[str, int] = {}
        for param in params:
            seen_names[param.name] = seen_names.get(param.name, 0) + 1
        for param_name, times in seen_names.items():
            if times > 1:
                warnings.append(f"opnums[{index}]: parameter name {_describe_value(param_name)} appears {times} times; "
                                "forward-reach edges match the last one")
    path_params = tuple(param.name for param in params if param.path_bearing)
    handle_params = tuple(param.name for param in params if param.system_handle)

    row_default = opnum_default
    if "impersonation_at_sink" in entry:
        row_default = parse_impersonation(entry.get("impersonation_at_sink"))

    edges, facts = _reach_edges(_sequence(entry.get("forward_reach"), f"{where} forward_reach"),
                                   params_by_name, limits, where, f"opnums[{index}]", warnings)

    coercion: List[ReachInfo] = []
    stripped: List[ReachInfo] = []
    other: List[ReachInfo] = []
    for edge in edges:
        capable_family = is_unc_capable(edge.sink_kind)
        if edge.path_bearing and capable_family and not edge.strips_remote_path:
            imp = effective_impersonation(edge.impersonation, row_default, treat_unknown_as_self)
            coercion.append(ReachInfo(
                param=edge.param, sink=edge.sink, sink_kind=edge.sink_kind, unc_capable=True,
                strips_remote_path=False, impersonation=imp, path_bearing=True,
            ))
        elif edge.path_bearing and capable_family and edge.strips_remote_path:
            stripped.append(edge)
        else:
            other.append(edge)

    reasons: List[str] = []
    if coercion:
        best = max((edge.impersonation for edge in coercion), key=rank)
        verdict = _verdict_for(best)
        sinks = ", ".join(sorted({edge.sink or edge.sink_kind.value for edge in coercion}))
        reasons.append(f"path parameter reaches UNC-capable sink(s): {sinks}")
        if best is Impersonation.SELF:
            reasons.append("sink runs reverted to self (machine/service identity): confused-deputy forced authentication")
        elif best is Impersonation.CLIENT:
            reasons.append("sink runs while impersonating the caller: coerces as the calling identity")
        else:
            reasons.append("impersonation state at the sink is unconfirmed")
        row_imp = best
    elif stripped:
        verdict = Verdict.PATH_STRIPPED
        reasons.append("path parameter reaches a UNC-capable sink, but the remote prefix is stripped before the sink")
        row_imp = Impersonation.UNKNOWN
    elif path_params and not edges:
        verdict = Verdict.UNRESOLVED
        reasons.append("path-bearing parameter(s) present, but no forward-reach was supplied to confirm a sink")
        row_imp = Impersonation.UNKNOWN
    else:
        verdict = Verdict.NO_GADGET
        if path_params:
            reasons.append("path-bearing parameter(s) present, but none reaches a UNC-capable sink")
            reasons.extend(_undecided_reasons(path_params, edges, facts))
        else:
            reasons.append("no path-bearing parameter")
        row_imp = Impersonation.UNKNOWN

    return OpnumRow(
        opnum=opnum,
        name=name,
        verdict=verdict,
        score=_SCORE[verdict],
        params=params,
        path_params=path_params,
        handle_params=handle_params,
        coercion_edges=tuple(coercion),
        stripped_edges=tuple(stripped),
        other_reaches=tuple(other),
        impersonation=row_imp,
        strips_remote_path=bool(stripped) and not coercion,
        reasons=tuple(reasons),
    )


def analyze_interface(interface: Any, *, limits: Limits = DEFAULT_LIMITS,
                      treat_unknown_as_self: bool = False,
                      progress: Optional[Callable[[int, int], None]] = None) -> Report:
    """Analyze one RPC interface and return its coercion-gadget :class:`.model.Report`.

    ``interface`` is the structured Binary Ninja analysis data: a mapping with an
    optional ``name``/``uuid`` and an ``opnums`` list, each opnum carrying
    ``params``, ``forward_reach`` and an optional ``impersonation_at_sink``.
    Malformed input raises :class:`.errors.ParseError`; an input larger than
    ``limits`` is truncated and the report records it (``truncated`` and a
    warning naming "at least" how many opnums there were), never dropped silently.
    An opnum value that is present but not a non-negative integer falls back to
    the entry's index, and a repeated opnum number is kept; both add a warning.

    ``progress``, when given, is called as ``progress(done, total)`` before each
    opnum is analyzed. A caller running the analysis in a cancellable background
    task may raise its own exception from it to abort; that exception propagates
    unchanged.
    """
    data = _require_mapping(interface, "interface")
    name = bounded_text(data.get("name") or data.get("interface"), limits.max_name_len, "interface")
    uuid = bounded_text(data.get("uuid") or data.get("uuid_str"), limits.max_name_len, "interface")
    opnum_default = parse_impersonation(data.get("impersonation_at_sink")) \
        if "impersonation_at_sink" in data else Impersonation.UNKNOWN

    raw_opnums = _sequence(data.get("opnums"), "opnums")
    warnings: List[str] = []
    truncated = False
    total = len(raw_opnums)
    processed = raw_opnums
    if total > limits.max_opnums:
        truncated = True
        processed = raw_opnums[: limits.max_opnums]
        warnings.append(f"input lists at least {total} opnums; only the first {limits.max_opnums} were analyzed")

    rows: List[OpnumRow] = []
    first_index: Dict[int, int] = {}
    count = len(processed)
    for index, entry in enumerate(processed):
        if progress is not None:
            progress(index, count)
        item = _require_mapping(entry, f"opnums[{index}]")
        row = _analyze_opnum(item, index, limits, opnum_default, treat_unknown_as_self, warnings)
        if row.opnum in first_index:
            warnings.append(f"opnums[{index}]: opnum {row.opnum} duplicates opnums[{first_index[row.opnum]}]")
        else:
            first_index[row.opnum] = index
        rows.append(row)
    if progress is not None:
        progress(count, count)

    return Report(interface=name, uuid=uuid, rows=tuple(rows), warnings=tuple(warnings),
                  truncated=truncated, opnums_seen=total)
