"""Immutable data model shared by the analysis stages.

Every value here is frozen and holds only plain data (strings, integers,
enumeration members and tuples), so a row can be compared, hashed and turned
into JSON without surprises, and nothing in the core keeps mutable state.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Tuple

__all__ = [
    "DEFAULT_LIMITS",
    "Impersonation",
    "Limits",
    "OpnumRow",
    "ParamInfo",
    "ParamCategory",
    "ReachInfo",
    "Report",
    "SinkKind",
    "Verdict",
]


class ParamCategory(enum.Enum):
    """What an RPC parameter looks like by name and NDR descriptor."""

    UNC = "unc"
    SHARE = "share"
    LOCATION = "location"
    STORE = "store"
    PATH = "path"
    FILE = "file"
    HANDLE = "handle"
    OTHER = "other"


class SinkKind(enum.Enum):
    """The resource family a reachable sink touches."""

    FILESYSTEM = "filesystem"
    UNC = "unc"
    CERTIFICATE = "certificate"
    LOADLIBRARY = "loadlibrary"
    REGISTRY = "registry"
    OTHER = "other"


class Impersonation(enum.Enum):
    """The thread identity in effect when a sink is reached."""

    SELF = "self"
    CLIENT = "client"
    UNKNOWN = "unknown"


class Verdict(enum.Enum):
    """The per-opnum coercion-gadget verdict, most to least severe."""

    COERCION_GADGET = "coercion-gadget"
    LIKELY_GADGET = "likely-gadget"
    CALLER_CONTEXT = "caller-context"
    PATH_STRIPPED = "path-stripped"
    UNRESOLVED = "unresolved"
    NO_GADGET = "no-gadget"


#: Resource families an attacker-chosen remote/UNC path can drive outbound.
UNC_CAPABLE_KINDS: Tuple[SinkKind, ...] = (
    SinkKind.FILESYSTEM,
    SinkKind.UNC,
    SinkKind.CERTIFICATE,
    SinkKind.LOADLIBRARY,
)

#: Parameter categories that can carry an attacker-controlled path.
PATH_CATEGORIES: Tuple[ParamCategory, ...] = (
    ParamCategory.UNC,
    ParamCategory.SHARE,
    ParamCategory.LOCATION,
    ParamCategory.STORE,
    ParamCategory.PATH,
    ParamCategory.FILE,
)


@dataclass(frozen=True)
class Limits:
    """Hard caps that keep the analysis bounded on hostile or oversized input."""

    max_opnums: int = 65536
    max_params: int = 4096
    max_reaches: int = 4096
    max_name_len: int = 4096


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class ParamInfo:
    """One classified RPC parameter."""

    name: str
    ndr_kind: str
    category: ParamCategory
    path_bearing: bool
    system_handle: bool


@dataclass(frozen=True)
class ReachInfo:
    """One forward-reach edge from a parameter to a sink, already classified."""

    param: str
    sink: str
    sink_kind: SinkKind
    unc_capable: bool
    strips_remote_path: bool
    impersonation: Impersonation
    path_bearing: bool


@dataclass(frozen=True)
class OpnumRow:
    """The coercion-gadget row computed for one opnum."""

    opnum: int
    name: str
    verdict: Verdict
    score: int
    params: Tuple[ParamInfo, ...] = ()
    path_params: Tuple[str, ...] = ()
    handle_params: Tuple[str, ...] = ()
    coercion_edges: Tuple[ReachInfo, ...] = ()
    stripped_edges: Tuple[ReachInfo, ...] = ()
    other_reaches: Tuple[ReachInfo, ...] = ()
    impersonation: Impersonation = Impersonation.UNKNOWN
    strips_remote_path: bool = False
    reasons: Tuple[str, ...] = ()

    @property
    def is_gadget(self) -> bool:
        """Whether the verdict is coercion-gadget, likely-gadget or caller-context."""
        return self.verdict in (Verdict.COERCION_GADGET, Verdict.LIKELY_GADGET, Verdict.CALLER_CONTEXT)


@dataclass(frozen=True)
class Report:
    """The full analysis of one RPC interface."""

    interface: str = ""
    uuid: str = ""
    rows: Tuple[OpnumRow, ...] = ()
    warnings: Tuple[str, ...] = ()
    truncated: bool = False
    opnums_seen: int = 0

    @property
    def gadgets(self) -> Tuple[OpnumRow, ...]:
        return tuple(row for row in self.rows if row.is_gadget)
