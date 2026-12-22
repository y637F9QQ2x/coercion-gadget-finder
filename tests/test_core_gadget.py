"""Tests for the coercion-gadget composition."""

from __future__ import annotations

import pytest

from coercion_gadget_finder.core.errors import LimitError, ParseError
from coercion_gadget_finder.core.gadget import analyze_interface
from coercion_gadget_finder.core.model import Impersonation, Limits, Verdict


def _opnum(opnum, name, params, reach, impersonation=None):
    entry = {"opnum": opnum, "name": name, "params": params, "forward_reach": reach}
    if impersonation is not None:
        entry["impersonation_at_sink"] = impersonation
    return entry


def _iface(opnums, **extra):
    data = {"name": "MS-EFSR", "uuid": "c681d488", "opnums": opnums}
    data.update(extra)
    return data


FILE_PARAM = [{"name": "FileName", "ndr_kind": "conformant_varying_string"}]
FS_REACH = [{"param": "FileName", "sink": "CreateFileW"}]


def test_petitpotam_shape_is_a_coercion_gadget():
    report = analyze_interface(_iface([_opnum(0, "EfsRpcOpenFileRaw", FILE_PARAM, FS_REACH, "self")]))
    assert report.interface == "MS-EFSR" and report.uuid == "c681d488"
    (row,) = report.rows
    assert row.verdict is Verdict.COERCION_GADGET and row.score == 90
    assert row.impersonation is Impersonation.SELF
    assert row.path_params == ("FileName",) and len(row.coercion_edges) == 1
    assert row.is_gadget


def test_unknown_impersonation_is_a_likely_gadget():
    report = analyze_interface(_iface([_opnum(1, "Op", FILE_PARAM, FS_REACH)]))
    assert report.rows[0].verdict is Verdict.LIKELY_GADGET and report.rows[0].score == 60


def test_client_impersonation_is_caller_context():
    report = analyze_interface(_iface([_opnum(2, "Op", FILE_PARAM, FS_REACH, "RpcImpersonateClient")]))
    assert report.rows[0].verdict is Verdict.CALLER_CONTEXT and report.rows[0].score == 30


def test_stripped_remote_path_is_not_a_gadget():
    reach = [{"param": "FileName", "sink": "CreateFileW", "strips_remote_path": True}]
    report = analyze_interface(_iface([_opnum(3, "Op", FILE_PARAM, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.PATH_STRIPPED and row.strips_remote_path and not row.is_gadget


def test_path_param_without_reach_is_unresolved():
    report = analyze_interface(_iface([_opnum(4, "Op", FILE_PARAM, [])]))
    assert report.rows[0].verdict is Verdict.UNRESOLVED


def test_path_param_to_registry_is_no_gadget():
    reach = [{"param": "FileName", "sink": "RegOpenKeyExW"}]
    report = analyze_interface(_iface([_opnum(5, "Op", FILE_PARAM, reach)]))
    row = report.rows[0]
    assert row.verdict is Verdict.NO_GADGET
    assert len(row.other_reaches) == 1


def test_no_path_param_is_no_gadget():
    params = [{"name": "Flags", "ndr_kind": "ulong"}]
    report = analyze_interface(_iface([_opnum(6, "Op", params, [])]))
    assert report.rows[0].verdict is Verdict.NO_GADGET


def test_reach_for_non_path_param_is_other():
    params = [{"name": "Flags", "ndr_kind": "ulong"}, {"name": "FileName", "ndr_kind": "conformant_string"}]
    reach = [{"param": "Flags", "sink": "CreateFileW"}, {"param": "FileName", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(7, "Op", params, reach, "self")]))
    row = report.rows[0]
    assert len(row.coercion_edges) == 1 and len(row.other_reaches) == 1


def test_per_reach_impersonation_overrides_opnum_default():
    reach = [{"param": "FileName", "sink": "CreateFileW", "impersonation": "self"}]
    report = analyze_interface(_iface([_opnum(8, "Op", FILE_PARAM, reach, "client")]))
    assert report.rows[0].verdict is Verdict.COERCION_GADGET


def test_interface_level_impersonation_default_applies():
    report = analyze_interface(_iface([_opnum(9, "Op", FILE_PARAM, FS_REACH)], impersonation_at_sink="self"))
    assert report.rows[0].verdict is Verdict.COERCION_GADGET


def test_treat_unknown_as_self_upgrades_likely_to_gadget():
    report = analyze_interface(_iface([_opnum(10, "Op", FILE_PARAM, FS_REACH)]), treat_unknown_as_self=True)
    assert report.rows[0].verdict is Verdict.COERCION_GADGET


def test_best_impersonation_among_edges_wins():
    reach = [
        {"param": "FileName", "sink": "CreateFileW", "impersonation": "client"},
        {"param": "FileName", "sink": "LoadLibraryW", "impersonation": "self"},
    ]
    report = analyze_interface(_iface([_opnum(11, "Op", FILE_PARAM, reach)]))
    assert report.rows[0].verdict is Verdict.COERCION_GADGET


def test_opnum_number_defaults_to_index_when_missing_or_bad():
    opnums = [
        {"name": "A", "params": [], "forward_reach": []},
        {"opnum": "0x7", "name": "B", "params": [], "forward_reach": []},
        {"opnum": -3, "name": "C", "params": [], "forward_reach": []},
    ]
    report = analyze_interface(_iface(opnums))
    assert [row.opnum for row in report.rows] == [0, 7, 2]


def test_truncation_records_at_least_count():
    opnums = [_opnum(i, f"Op{i}", [], []) for i in range(5)]
    report = analyze_interface(_iface(opnums), limits=Limits(max_opnums=2))
    assert report.truncated and report.opnums_seen == 5 and len(report.rows) == 2
    assert any("at least 5" in warning for warning in report.warnings)


def test_malformed_input_raises_parse_error():
    with pytest.raises(ParseError):
        analyze_interface([])
    with pytest.raises(ParseError):
        analyze_interface({"opnums": "not a list"})
    with pytest.raises(ParseError):
        analyze_interface({"opnums": [42]})
    with pytest.raises(ParseError):
        analyze_interface({"opnums": [{"params": "nope"}]})
    with pytest.raises(ParseError):
        analyze_interface({"opnums": [{"params": [], "forward_reach": [7]}]})


def test_param_and_reach_caps_raise_limit_error():
    big_params = [{"name": f"P{i}", "ndr_kind": "ulong"} for i in range(5)]
    with pytest.raises(LimitError):
        analyze_interface(_iface([{"opnum": 0, "params": big_params, "forward_reach": []}]),
                          limits=Limits(max_params=2))
    big_reach = [{"param": "x", "sink": "y"} for _ in range(5)]
    with pytest.raises(LimitError):
        analyze_interface(_iface([{"opnum": 0, "params": [], "forward_reach": big_reach}]),
                          limits=Limits(max_reaches=2))


def test_scalar_and_container_fields_are_coerced():
    # opnum fields given as odd JSON types must not crash: bool/list names drop to empty, etc.
    opnums = [{"opnum": True, "name": ["x"], "params": None, "forward_reach": None}]
    report = analyze_interface(_iface(opnums))
    row = report.rows[0]
    assert row.opnum == 0 and row.name == "" and row.verdict is Verdict.NO_GADGET


@pytest.mark.parametrize("bad", ["bad", -3, 3.0, "-0x10", True, ["x"]])
def test_bad_opnum_value_falls_back_to_index_with_a_warning(bad):
    opnums = [{"opnum": 1, "name": "A", "params": [], "forward_reach": []},
              {"opnum": bad, "name": "B", "params": [], "forward_reach": []}]
    report = analyze_interface(_iface(opnums))
    assert [row.opnum for row in report.rows] == [1, 1]
    assert any(w.startswith("opnums[1]: opnum value") and "using index 1" in w for w in report.warnings)
    assert any("opnum 1 duplicates opnums[0]" in w for w in report.warnings)


def test_missing_opnum_falls_back_to_index_without_a_warning():
    report = analyze_interface(_iface([{"name": "A", "params": [], "forward_reach": []},
                                       {"opnum": None, "name": "B", "params": [], "forward_reach": []}]))
    assert [row.opnum for row in report.rows] == [0, 1] and report.warnings == ()


def test_long_bad_opnum_string_is_shortened_in_the_warning():
    report = analyze_interface(_iface([{"opnum": "z" * 4000, "params": [], "forward_reach": []}]))
    (warning,) = report.warnings
    assert len(warning) < 200 and "..." in warning


def test_duplicate_opnum_numbers_are_kept_and_warned():
    opnums = [_opnum(5, "A", [], []), _opnum(5, "B", [], []), _opnum("0x5", "C", [], [])]
    report = analyze_interface(_iface(opnums))
    assert [row.name for row in report.rows] == ["A", "B", "C"]
    assert sum("duplicates opnums[0]" in w for w in report.warnings) == 2


def test_progress_callback_is_called_per_opnum():
    calls = []
    analyze_interface(_iface([_opnum(i, "Op", [], []) for i in range(3)]),
                      progress=lambda done, total: calls.append((done, total)))
    assert calls == [(0, 3), (1, 3), (2, 3), (3, 3)]


def test_progress_callback_exception_aborts_the_analysis():
    class Stop(Exception):
        pass

    seen = []

    def progress(done, total):
        seen.append(done)
        if done == 1:
            raise Stop()

    with pytest.raises(Stop):
        analyze_interface(_iface([_opnum(i, "Op", [], []) for i in range(5)]), progress=progress)
    assert seen == [0, 1]
