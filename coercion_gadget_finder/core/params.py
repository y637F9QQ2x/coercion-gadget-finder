"""Classify an RPC parameter as path-bearing, a system handle, or neither.

Classification uses two independent signals, both supplied by the caller in
the documented input schema: the parameter name (a PetitPotam-shape
gadget almost always names the coercible argument ``*Path``, ``*File``,
``*Share``, ``*UNC``, ``*Location`` or ``*Store``) and the NDR descriptor of
the argument (a conformant string carries a path; a context handle does not).
The name proposes a category; the NDR descriptor confirms or vetoes whether the
argument can actually carry attacker text.
"""

from __future__ import annotations

import re
from typing import Tuple

from .coerce import bounded_text, fold_text
from .model import ParamCategory, ParamInfo

__all__ = [
    "HANDLE_NDR_KINDS",
    "NON_STRING_NDR_KINDS",
    "STRING_NDR_KINDS",
    "classify_param",
    "normalize_ndr_kind",
]

#: Ordered (category, pattern): the first pattern that matches the name wins, so
#: the more specific coercion categories (UNC, share) are tried before plain path/file.
_NAME_PATTERNS: Tuple[Tuple[ParamCategory, "re.Pattern[str]"], ...] = (
    (ParamCategory.UNC, re.compile(r"unc", re.IGNORECASE)),
    (ParamCategory.SHARE, re.compile(r"share", re.IGNORECASE)),
    (ParamCategory.LOCATION, re.compile(r"location", re.IGNORECASE)),
    (ParamCategory.STORE, re.compile(r"store", re.IGNORECASE)),
    (ParamCategory.HANDLE, re.compile(r"handle|hkey|hfile|hstore", re.IGNORECASE)),
    (ParamCategory.PATH, re.compile(r"path", re.IGNORECASE)),
    (ParamCategory.FILE, re.compile(r"file|folder|directory|\bdir\b", re.IGNORECASE)),
)

#: NDR descriptors that carry a counted character string (and thus a path).
STRING_NDR_KINDS = frozenset({
    "string", "conformant_string", "conformant_varying_string", "varying_string",
    "wchar_string", "wstring", "lpwstr", "lpcwstr", "pwstr", "wchar_t_string",
    "unique_wstr", "ref_wstr", "ptr_wstr", "char_string", "cstr", "wstr",
    # NDR format characters (FC_ prefix removed by normalize_ndr_kind)
    "cstring", "c_cstring", "c_wstring", "bstring", "c_bstring", "sstring", "c_sstring",
})

#: NDR descriptors that are opaque handles, never attacker text.
HANDLE_NDR_KINDS = frozenset({
    "handle_t", "context_handle", "ndr_context_handle", "ndr64_context_handle",
    "rpc_binding_handle", "system_handle", "pcontext_handle",
    # NDR format characters (FC_ prefix removed by normalize_ndr_kind)
    "bind_context", "bind_primitive", "bind_generic", "auto_handle", "callback_handle",
})

#: NDR descriptors that are scalars, never a path even when the name says so.
NON_STRING_NDR_KINDS = frozenset({
    "byte", "char", "small", "short", "long", "hyper", "int", "int3264",
    "dword", "ulong", "ushort", "uchar", "uint", "boolean", "float", "double",
    "enum", "enum16", "guid", "void",
    # NDR format characters (FC_ prefix removed by normalize_ndr_kind)
    "usmall", "wchar", "enum32", "uint3264", "error_status_t", "ignore",
})


def normalize_ndr_kind(raw: object) -> str:
    """Fold an NDR descriptor name to a lowercase token (``FC_CSTRING`` and ``LPWSTR`` alike).

    Total: a value that cannot be rendered as bounded text (an oversized integer
    or string) folds to ``""``, so this never raises on hostile input.
    """
    text = fold_text(raw).strip().lower()
    if text.startswith("fc_"):
        text = text[3:]
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")


def _category_for_name(name: str) -> ParamCategory:
    for category, pattern in _NAME_PATTERNS:
        if pattern.search(name):
            return category
    return ParamCategory.OTHER


def classify_param(name: object, ndr_kind: object, max_name_len: int = 4096) -> ParamInfo:
    """Classify one parameter from its name and NDR descriptor.

    ``name`` and ``ndr_kind`` may be any JSON scalar; they are coerced to text.
    A name OR NDR descriptor longer than ``max_name_len`` characters (or an
    integer too large to render within that many digits) raises
    :class:`ParseError` rather than being silently truncated, so oversized input
    is rejected, never hidden and never crashed on in ``str()``.
    """
    text = bounded_text(name, max_name_len)
    kind = normalize_ndr_kind(bounded_text(ndr_kind, max_name_len))
    category = _category_for_name(text)

    is_handle_ndr = kind in HANDLE_NDR_KINDS
    is_string_ndr = kind in STRING_NDR_KINDS
    is_scalar_ndr = kind in NON_STRING_NDR_KINDS
    system_handle = is_handle_ndr or category == ParamCategory.HANDLE

    path_name = category in (ParamCategory.UNC, ParamCategory.SHARE, ParamCategory.LOCATION,
                             ParamCategory.STORE, ParamCategory.PATH, ParamCategory.FILE)
    # A path name carries a path unless the NDR descriptor proves it cannot
    # (a counted handle or a plain scalar such as a ULONG id).  An unrecognized
    # NDR descriptor does not veto a path name: the name is the stronger signal.
    path_bearing = path_name and not is_handle_ndr and not is_scalar_ndr
    # Belt and braces: a clearly string NDR descriptor keeps a path-ish name path-bearing
    # even if some future scalar token sneaks into the scalar set.
    if is_string_ndr and path_name:
        path_bearing = True
    return ParamInfo(name=text, ndr_kind=kind, category=category, path_bearing=path_bearing,
                     system_handle=system_handle)
