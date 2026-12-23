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


def test_case_mismatched_reach_param_matches_with_a_warning():
    reach = [{"param": "filename", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", FILE_PARAM, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.COERCION_GADGET
    assert row.coercion_edges[0].param == "filename"  # the supplied text is reported unchanged
    (warning,) = report.warnings
    assert warning.startswith("opnums[0] forward_reach[0]:") and "matched parameter 'FileName' ignoring case" in warning


def test_unknown_reach_param_is_warned_and_not_path_bearing():
    reach = [{"param": "arg2", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", FILE_PARAM, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.NO_GADGET and not row.other_reaches[0].path_bearing
    (warning,) = report.warnings
    assert "param 'arg2' names no parameter of this opnum" in warning


def test_exact_match_wins_over_case_insensitive():
    params = [{"name": "FileName", "ndr_kind": "ulong"}, {"name": "filename", "ndr_kind": "conformant_string"}]
    reach = [{"param": "filename", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, reach, "self")]))
    assert report.rows[0].verdict is Verdict.COERCION_GADGET and report.warnings == ()


def test_ambiguous_case_insensitive_reach_param_is_warned():
    params = [{"name": "FileName", "ndr_kind": "conformant_string"}, {"name": "FILENAME", "ndr_kind": "ulong"}]
    reach = [{"param": "filename", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, reach, "self")]))
    assert report.rows[0].verdict is Verdict.NO_GADGET
    (warning,) = report.warnings
    assert "matches several parameters ignoring case" in warning


def test_duplicate_param_names_are_warned_and_last_wins():
    params = [{"name": "FileName", "ndr_kind": "ulong"}, {"name": "Flags", "ndr_kind": "ulong"},
              {"name": "FileName", "ndr_kind": "conformant_string"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, FS_REACH, "self")]))
    assert report.rows[0].verdict is Verdict.COERCION_GADGET
    (warning,) = report.warnings
    assert warning == "opnums[0]: parameter name 'FileName' appears 2 times; forward-reach edges match the last one"


def test_no_gadget_reasons_name_unreached_path_params():
    params = FILE_PARAM + [{"name": "Flags", "ndr_kind": "ulong"}]
    reach = [{"param": "Flags", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(1, "Op", params, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.NO_GADGET
    assert row.reasons[0] == "path-bearing parameter(s) present, but none reaches a UNC-capable sink"
    assert row.reasons[1] == ("no forward-reach edge was supplied for path parameter(s) FileName; "
                              "their sinks are undecided")
    assert len(row.reasons) == 2


def test_no_gadget_reasons_name_unclassified_sinks():
    reach = [{"param": "FileName", "sink": "InternalOpenThing"}, {"param": "FileName", "sink": "InternalOpenThing"},
             {"param": "FileName", "sink": ""}, {"param": "FileName", "sink": "RegOpenKeyExW"}]
    report = analyze_interface(_iface([_opnum(2, "Op", FILE_PARAM, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.NO_GADGET and len(row.reasons) == 2
    assert row.reasons[1] == ("sink(s) not in the built-in table, so not treated as UNC-capable: "
                              "InternalOpenThing, (unnamed sink); declare sink_kind to classify them")


def test_no_gadget_reasons_confirmed_negative_adds_nothing():
    reach = [{"param": "FileName", "sink": "RegOpenKeyExW"}]
    report = analyze_interface(_iface([_opnum(3, "Op", FILE_PARAM, reach, "self")]))
    assert report.rows[0].reasons == ("path-bearing parameter(s) present, but none reaches a UNC-capable sink",)


def test_no_gadget_reason_name_lists_are_bounded():
    params = [{"name": f"File{i}", "ndr_kind": "conformant_string"} for i in range(20)]
    reach = [{"param": "File0", "sink": "RegOpenKeyExW"}]
    report = analyze_interface(_iface([_opnum(4, "Op", params, reach)]))
    reason = report.rows[0].reasons[1]
    assert "File1, File2" in reason and "File16" in reason and "File17" not in reason
    assert "and 3 more" in reason


def test_declared_sink_kind_still_turns_an_unknown_sink_into_a_gadget():
    reach = [{"param": "FileName", "sink": "InternalOpenThing", "sink_kind": "filesystem"}]
    report = analyze_interface(_iface([_opnum(5, "Op", FILE_PARAM, reach, "self")]))
    assert report.rows[0].verdict is Verdict.COERCION_GADGET


def test_many_unmatched_reach_params_give_one_counted_warning_per_opnum():
    reach = [{"param": f"arg{i}", "sink": "RegOpenKeyExW"} for i in range(40)]
    reach += [{"param": "filename", "sink": "RegOpenKeyExW"} for _ in range(3)]
    report = analyze_interface(_iface([_opnum(0, "Op", FILE_PARAM, reach), _opnum(1, "Op", FILE_PARAM, reach)]))
    assert len(report.warnings) == 4  # one per category per opnum, not one per edge
    unmatched = report.warnings[1]
    assert unmatched.startswith("opnums[0]: 40 forward-reach params name no parameter of this opnum")
    assert "'arg0', 'arg1'" in unmatched and "'arg15'" in unmatched and "'arg16'" not in unmatched
    assert unmatched.endswith("and 24 more")
    assert report.warnings[0] == ("opnums[0]: 3 forward-reach params matched a parameter only ignoring case: "
                                  "'filename'")
    assert report.warnings[2].startswith("opnums[1]: 3 forward-reach")


def test_ambiguous_reach_param_with_alike_candidates_is_path_bearing():
    params = [{"name": "FileName", "ndr_kind": "conformant_string"}, {"name": "FILENAME", "ndr_kind": "wstring"}]
    reach = [{"param": "filename", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.COERCION_GADGET and row.coercion_edges[0].param == "filename"
    (warning,) = report.warnings
    assert "matches several parameters ignoring case, all classified alike" in warning
    assert "uses parameter 'FileName'" in warning


def test_summarized_alike_reach_params_name_the_parameter_each_edge_uses():
    params = [{"name": "Mode", "ndr_kind": "ulong"}, {"name": "MODE", "ndr_kind": "ulong"}]
    reach = [{"param": "mode", "sink": "RegOpenKeyExW"} for _ in range(7)]
    reach += [{"param": "MoDe", "sink": "RegOpenKeyExW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, reach)]))
    (warning,) = report.warnings
    assert warning == ("opnums[0]: 8 forward-reach params match several parameters ignoring case, all classified "
                       "alike; each edge uses the first one: 'mode' -> 'Mode', 'MoDe' -> 'Mode'")


def test_ambiguous_reach_param_is_reported_as_unresolved_not_as_missing():
    params = [{"name": "FileName", "ndr_kind": "conformant_string"}, {"name": "FILENAME", "ndr_kind": "ulong"}]
    reach = [{"param": "filename", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, reach, "self")]))
    row = report.rows[0]
    assert row.verdict is Verdict.NO_GADGET
    assert row.reasons == (
        "path-bearing parameter(s) present, but none reaches a UNC-capable sink",
        "forward-reach edge param(s) 'filename' did not resolve to a unique parameter; "
        "their edges are treated as not path-bearing",
    )


def test_unmatched_reach_param_is_named_in_the_reasons():
    reach = [{"param": "arg2", "sink": "CreateFileW"}, {"param": "arg2", "sink": "CopyFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", FILE_PARAM, reach, "self")]))
    reasons = report.rows[0].reasons
    assert reasons[1] == "no forward-reach edge was supplied for path parameter(s) FileName; their sinks are undecided"
    assert reasons[2] == ("forward-reach edge param(s) 'arg2' did not resolve to a unique parameter; "
                          "their edges are treated as not path-bearing")


def test_repeated_path_param_name_is_listed_once_in_the_reasons():
    params = FILE_PARAM + FILE_PARAM + [{"name": "Flags", "ndr_kind": "ulong"}]
    reach = [{"param": "Flags", "sink": "CreateFileW"}]
    report = analyze_interface(_iface([_opnum(0, "Op", params, reach)]))
    assert report.rows[0].reasons[1] == ("no forward-reach edge was supplied for path parameter(s) FileName; "
                                         "their sinks are undecided")


def test_declared_other_sink_kind_is_not_told_to_declare_sink_kind():
    reach = [{"param": "FileName", "sink": "InternalOpenThing", "sink_kind": "Other"},
             {"param": "FileName", "sink": "InternalCloseThing"},
             {"param": "FileName", "sink": "Mystery", "sink_kind": "bogus"}]
    report = analyze_interface(_iface([_opnum(0, "Op", FILE_PARAM, reach)]))
    reasons = report.rows[0].reasons
    assert reasons[1] == ("sink(s) not in the built-in table, so not treated as UNC-capable: "
                          "InternalCloseThing, Mystery; declare sink_kind to classify them")
    assert reasons[2] == "sink(s) with declared sink_kind other, so not treated as UNC-capable: InternalOpenThing"
    assert len(reasons) == 3
