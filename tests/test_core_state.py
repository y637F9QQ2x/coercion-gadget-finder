"""Tests for impersonation-state interpretation."""

from __future__ import annotations

import pytest

from coercion_gadget_finder.core.model import Impersonation
from coercion_gadget_finder.core.state import effective_impersonation, parse_impersonation, rank


@pytest.mark.parametrize("value, expected", [
    ("self", Impersonation.SELF),
    ("RevertToSelf", Impersonation.SELF),
    ("reverted to self", Impersonation.SELF),
    ("system", Impersonation.SELF),
    ("machine", Impersonation.SELF),
    ("client", Impersonation.CLIENT),
    ("RpcImpersonateClient", Impersonation.CLIENT),
    ("impersonating the caller", Impersonation.CLIENT),
    ("caller", Impersonation.CLIENT),
    ("", Impersonation.UNKNOWN),
    (None, Impersonation.UNKNOWN),
    ("who knows", Impersonation.UNKNOWN),
])
def test_parse_impersonation(value, expected):
    assert parse_impersonation(value) == expected


def test_rank_orders_self_highest():
    assert rank(Impersonation.SELF) > rank(Impersonation.UNKNOWN) > rank(Impersonation.CLIENT)


def test_effective_prefers_reach_state():
    assert effective_impersonation(Impersonation.SELF, Impersonation.CLIENT) is Impersonation.SELF
    assert effective_impersonation(Impersonation.CLIENT, Impersonation.SELF) is Impersonation.CLIENT


def test_effective_falls_back_to_opnum_default():
    assert effective_impersonation(None, Impersonation.SELF) is Impersonation.SELF
    assert effective_impersonation(Impersonation.UNKNOWN, Impersonation.CLIENT) is Impersonation.CLIENT


def test_effective_treat_unknown_as_self():
    assert effective_impersonation(None, Impersonation.UNKNOWN, treat_unknown_as_self=True) is Impersonation.SELF
    assert effective_impersonation(None, Impersonation.UNKNOWN, treat_unknown_as_self=False) is Impersonation.UNKNOWN
    # a confirmed client state is never upgraded
    assert effective_impersonation(Impersonation.CLIENT, Impersonation.UNKNOWN,
                                   treat_unknown_as_self=True) is Impersonation.CLIENT
