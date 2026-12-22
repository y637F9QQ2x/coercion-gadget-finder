"""Classify a supplied forward-reach edge: which sink a parameter reaches and its family.

The caller supplies, per opnum, the forward-reach from its own Binary Ninja
analysis in the documented input schema: a list of
``{param, sink, sink_kind?, strips_remote_path?}`` edges from an argument to a
filesystem, UNC, certificate-store, LoadLibrary or registry sink. This module
only names the sink family (so a caller need not pre-classify every Win32 and
Nt variant) and decides whether the family can be driven by a remote/UNC path.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Mapping

from .coerce import fold_text
from .model import UNC_CAPABLE_KINDS, SinkKind

__all__ = ["SINK_KINDS", "classify_sink", "is_unc_capable"]

#: Canonical sink base names (no trailing ``A``/``W``, no namespace) to their family.
SINK_KINDS: Mapping[str, SinkKind] = MappingProxyType({
    # filesystem
    "createfile": SinkKind.FILESYSTEM,
    "createfile2": SinkKind.FILESYSTEM,
    "createfiletransacted": SinkKind.FILESYSTEM,
    "openfile": SinkKind.FILESYSTEM,
    "reopenfile": SinkKind.FILESYSTEM,
    "movefile": SinkKind.FILESYSTEM,
    "movefileex": SinkKind.FILESYSTEM,
    "movefilewithprogress": SinkKind.FILESYSTEM,
    "copyfile": SinkKind.FILESYSTEM,
    "copyfileex": SinkKind.FILESYSTEM,
    "copyfile2": SinkKind.FILESYSTEM,
    "replacefile": SinkKind.FILESYSTEM,
    "deletefile": SinkKind.FILESYSTEM,
    "getfileattributes": SinkKind.FILESYSTEM,
    "getfileattributesex": SinkKind.FILESYSTEM,
    "setfileattributes": SinkKind.FILESYSTEM,
    "findfirstfile": SinkKind.FILESYSTEM,
    "findfirstfileex": SinkKind.FILESYSTEM,
    "createdirectory": SinkKind.FILESYSTEM,
    "removedirectory": SinkKind.FILESYSTEM,
    "createhardlink": SinkKind.FILESYSTEM,
    "getfilesecurity": SinkKind.FILESYSTEM,
    "setfilesecurity": SinkKind.FILESYSTEM,
    "ntcreatefile": SinkKind.FILESYSTEM,
    "ntopenfile": SinkKind.FILESYSTEM,
    "zwcreatefile": SinkKind.FILESYSTEM,
    "zwopenfile": SinkKind.FILESYSTEM,
    "shfileoperation": SinkKind.FILESYSTEM,
    "shcreatedirectory": SinkKind.FILESYSTEM,
    "createsymboliclink": SinkKind.FILESYSTEM,
    "pathfileexists": SinkKind.FILESYSTEM,
    "getnamedsecurityinfo": SinkKind.FILESYSTEM,
    "setnamedsecurityinfo": SinkKind.FILESYSTEM,
    "getvolumepathname": SinkKind.FILESYSTEM,
    "getvolumeinformation": SinkKind.FILESYSTEM,
    "getdiskfreespace": SinkKind.FILESYSTEM,
    "getprivateprofilestring": SinkKind.FILESYSTEM,
    "writeprivateprofilestring": SinkKind.FILESYSTEM,
    "ntqueryattributesfile": SinkKind.FILESYSTEM,
    "ntqueryfullattributesfile": SinkKind.FILESYSTEM,
    "zwqueryattributesfile": SinkKind.FILESYSTEM,
    "zwqueryfullattributesfile": SinkKind.FILESYSTEM,
    "iocreatefile": SinkKind.FILESYSTEM,
    "fltcreatefile": SinkKind.FILESYSTEM,
    "fltcreatefileex": SinkKind.FILESYSTEM,
    # explicit UNC / network share
    "wnetaddconnection": SinkKind.UNC,
    "wnetaddconnection2": SinkKind.UNC,
    "wnetaddconnection3": SinkKind.UNC,
    "wnetuseconnection": SinkKind.UNC,
    "netuseadd": SinkKind.UNC,
    "netpgetfilesecurity": SinkKind.UNC,
    "regconnectregistry": SinkKind.UNC,
    "openbackupeventlog": SinkKind.UNC,
    # certificate store
    "certopenstore": SinkKind.CERTIFICATE,
    "certopensystemstore": SinkKind.CERTIFICATE,
    "certregistersystemstore": SinkKind.CERTIFICATE,
    "certaddencodedcertificatetostore": SinkKind.CERTIFICATE,
    "cryptqueryobject": SinkKind.CERTIFICATE,
    # module load
    "loadlibrary": SinkKind.LOADLIBRARY,
    "loadlibraryex": SinkKind.LOADLIBRARY,
    "loadpackagedlibrary": SinkKind.LOADLIBRARY,
    "ldrloaddll": SinkKind.LOADLIBRARY,
    # process image load (an image path on a share is opened over SMB)
    "createprocess": SinkKind.LOADLIBRARY,
    "createprocessasuser": SinkKind.LOADLIBRARY,
    "shellexecute": SinkKind.LOADLIBRARY,
    # registry (not remotely coercible on its own)
    "regopenkey": SinkKind.REGISTRY,
    "regopenkeyex": SinkKind.REGISTRY,
    "regcreatekey": SinkKind.REGISTRY,
    "regcreatekeyex": SinkKind.REGISTRY,
    "regdeletekey": SinkKind.REGISTRY,
    "regsetvalue": SinkKind.REGISTRY,
    "reggetvalue": SinkKind.REGISTRY,
    "regloadkey": SinkKind.REGISTRY,
    "regsavekey": SinkKind.REGISTRY,
    "regrestorekey": SinkKind.REGISTRY,
})

_UNC_CAPABLE = frozenset(UNC_CAPABLE_KINDS)


#: Symbol prefixes that wrap an API name without changing it: the import-table
#: pointer (``__imp_``, x86 ``__imp__``) and a jump thunk (``j_``).
_WRAPPER_PREFIXES = ("imp_", "j_")
_STDCALL_SUFFIX = re.compile(r"@[0-9]+$")


def _base_name(name: object) -> str:
    """Fold a sink spelling to its lookup key: drop namespace, module and symbol decoration.

    Removes a namespace or module qualifier, leading underscores, an import or
    thunk prefix (``__imp_``, ``j_``) and an x86 stdcall ``@N`` suffix; the
    trailing A/W and ``Ex``/digits are folded later by :func:`_candidates`.
    Total: an oversized integer or string folds to ``""`` (hence an ``OTHER``
    sink), so this never raises on hostile input.
    """
    text = fold_text(name).strip()
    for separator in ("!", "::", "."):
        if separator in text:
            text = text.rsplit(separator, 1)[-1]
    text = _STDCALL_SUFFIX.sub("", text).lstrip("_").lower()
    changed = True
    while changed:  # each pass shortens the text, so this terminates
        changed = False
        for prefix in _WRAPPER_PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix):].lstrip("_")
                changed = True
    return text


def _candidates(base: str) -> "list[str]":
    seen = []
    forms = [base]
    if base[-1:] in ("a", "w"):  # ASCII/Wide variants
        forms.append(base[:-1])
    for form in forms:
        for candidate in (form, form.rstrip("0123456789"),
                          form[:-2] if form.endswith("ex") else form):
            if candidate and candidate not in seen:
                seen.append(candidate)
    return seen


def classify_sink(name: object, declared_kind: object = None) -> SinkKind:
    """The resource family of a sink.

    ``declared_kind`` (the caller's own ``sink_kind``) wins when it names a known
    family; otherwise the sink name is matched against the built-in table, and an
    unknown sink is :attr:`SinkKind.OTHER`.
    """
    if declared_kind is not None:
        token = fold_text(declared_kind).strip().lower()
        for kind in SinkKind:
            if token == kind.value:
                return kind
    base = _base_name(name)
    for candidate in _candidates(base):
        found = SINK_KINDS.get(candidate)
        if found is not None:
            return found
    return SinkKind.OTHER


def is_unc_capable(kind: SinkKind) -> bool:
    """Whether an attacker-chosen UNC/remote path given to this family drives an outbound connection."""
    return kind in _UNC_CAPABLE
