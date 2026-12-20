"""Tests for the data model."""

from __future__ import annotations

from coercion_gadget_finder.core.model import (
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


def test_enum_values_are_stable_strings():
    assert ParamCategory.UNC.value == "unc"
    assert SinkKind.FILESYSTEM.value == "filesystem"
    assert Impersonation.SELF.value == "self"
    assert Verdict.COERCION_GADGET.value == "coercion-gadget"


def test_default_limits():
    assert DEFAULT_LIMITS == Limits()
    assert DEFAULT_LIMITS.max_opnums == 65536


def test_rows_are_frozen_and_hashable():
    row = OpnumRow(opnum=0, name="x", verdict=Verdict.NO_GADGET, score=0)
    assert hash(row) == hash(OpnumRow(opnum=0, name="x", verdict=Verdict.NO_GADGET, score=0))
    assert row.params == ()


def test_is_gadget_property():
    for verdict in (Verdict.COERCION_GADGET, Verdict.LIKELY_GADGET, Verdict.CALLER_CONTEXT):
        assert OpnumRow(opnum=0, name="", verdict=verdict, score=1).is_gadget
    for verdict in (Verdict.PATH_STRIPPED, Verdict.UNRESOLVED, Verdict.NO_GADGET):
        assert not OpnumRow(opnum=0, name="", verdict=verdict, score=0).is_gadget


def test_report_gadgets_filter():
    gadget = OpnumRow(opnum=1, name="a", verdict=Verdict.COERCION_GADGET, score=90)
    plain = OpnumRow(opnum=2, name="b", verdict=Verdict.NO_GADGET, score=0)
    report = Report(interface="i", uuid="u", rows=(gadget, plain))
    assert report.gadgets == (gadget,)


def test_param_and_reach_info_fields():
    param = ParamInfo(name="FileName", ndr_kind="conformant_string", category=ParamCategory.FILE,
                      path_bearing=True, system_handle=False)
    assert param.path_bearing and not param.system_handle
    edge = ReachInfo(param="FileName", sink="CreateFileW", sink_kind=SinkKind.FILESYSTEM, unc_capable=True,
                     strips_remote_path=False, impersonation=Impersonation.SELF, path_bearing=True)
    assert edge.unc_capable and edge.impersonation is Impersonation.SELF
