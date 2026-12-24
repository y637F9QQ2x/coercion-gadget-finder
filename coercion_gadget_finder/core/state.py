"""Interpret the impersonation state in effect at a sink.

The classic forced-authentication gadget (MS-EFSR PetitPotam, MS-RPRN
PrinterBug, MS-DFSNM DFSCoerce) reaches its filesystem/UNC sink while the server
thread runs as *itself* (the machine or service account) rather than
impersonating the low-privileged caller: the server, as a confused deputy, then
authenticates to the attacker-chosen host. This module folds the caller-supplied
impersonation state (``RevertToSelf``, ``RpcImpersonateClient`` and the other
tokens listed in :func:`parse_impersonation`) into the three cases the verdict
needs, and resolves a per-reach override against the per-opnum default.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Optional

from .coerce import fold_text
from .model import Impersonation

__all__ = ["effective_impersonation", "parse_impersonation", "rank"]

#: Severity rank: a higher number is a more dangerous confused-deputy state.
_RANK = MappingProxyType({Impersonation.SELF: 2, Impersonation.UNKNOWN: 1, Impersonation.CLIENT: 0})


def parse_impersonation(value: object) -> Impersonation:
    """Fold a free-text impersonation note to one of the three cases.

    ``RevertToSelf``, ``self``, ``system`` and ``machine`` map to
    :attr:`Impersonation.SELF`; ``RpcImpersonateClient``, ``client``, ``caller``
    and ``impersonating`` to :attr:`Impersonation.CLIENT`; anything else, empty
    included, to :attr:`Impersonation.UNKNOWN`. Total: an oversized integer or
    string folds to ``""`` (hence ``UNKNOWN``), so this never raises.
    """
    text = fold_text(value).strip().lower()
    if not text:
        return Impersonation.UNKNOWN
    for member in Impersonation:
        if text == member.value:
            return member
    if "revert" in text or "reverttoself" in text or text in ("system", "machine", "localsystem"):
        return Impersonation.SELF
    if "imperson" in text or "client" in text or "caller" in text:
        return Impersonation.CLIENT
    if "self" in text:
        return Impersonation.SELF
    return Impersonation.UNKNOWN


def rank(state: Impersonation) -> int:
    """A comparable severity for an impersonation state (SELF highest)."""
    return _RANK[state]


def effective_impersonation(reach_state: Optional[Impersonation], opnum_default: Impersonation,
                            treat_unknown_as_self: bool = False) -> Impersonation:
    """The impersonation at a sink: the per-reach state if known, else the opnum default.

    With ``treat_unknown_as_self`` an unresolved state is read as the dangerous
    case (a conservative mode for triage): a reached UNC-capable sink whose
    impersonation nobody confirmed is treated as reverted to self.
    """
    state = reach_state if reach_state is not None and reach_state is not Impersonation.UNKNOWN else opnum_default
    if state is Impersonation.UNKNOWN and treat_unknown_as_self:
        return Impersonation.SELF
    return state
