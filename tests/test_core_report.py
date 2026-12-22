"""Tests for the JSON and Markdown rendering, and the orchestrator entry point."""

from __future__ import annotations

import json

import pytest

from coercion_gadget_finder.core.errors import ParseError
from coercion_gadget_finder.core.gadget import analyze_interface
from coercion_gadget_finder.core.model import Limits
from coercion_gadget_finder.core.report import (
    coercion_gadget_finder,
    markdown_report,
    plaintext_report,
    report_to_dict,
)

GADGET = {
    "name": "MS-EFSR",
    "uuid": "c681d488",
    "opnums": [
        {"opnum": 0, "name": "EfsRpcOpenFileRaw",
         "params": [{"name": "FileName", "ndr_kind": "conformant_varying_string"}],
         "forward_reach": [{"param": "FileName", "sink": "CreateFileW"}],
         "impersonation_at_sink": "self"},
        {"opnum": 1, "name": "Boring", "params": [{"name": "Flags", "ndr_kind": "ulong"}],
         "forward_reach": []},
    ],
}


def test_coercion_gadget_finder_returns_json_serializable_dict():
    result = coercion_gadget_finder(GADGET)
    text = json.dumps(result)  # must not raise
    assert json.loads(text)["interface"] == "MS-EFSR"
    assert result["opnums_seen"] == 2 and result["opnums_analyzed"] == 2
    assert result["gadget_opnums"] == [0]
    assert result["counts"]["coercion-gadget"] == 1 and result["counts"]["no-gadget"] == 1
    gadget_row = result["rows"][0]
    assert gadget_row["verdict"] == "coercion-gadget" and gadget_row["is_gadget"]
    assert gadget_row["coercion_edges"][0]["sink"] == "CreateFileW"
    assert gadget_row["params"][0]["category"] == "file"


def test_coercion_gadget_finder_rejects_non_dict():
    with pytest.raises(ParseError):
        coercion_gadget_finder("not a dict")


def test_coercion_gadget_finder_passes_treat_unknown_as_self():
    data = {"opnums": [{"opnum": 0, "name": "Op",
                        "params": [{"name": "Path", "ndr_kind": "lpwstr"}],
                        "forward_reach": [{"param": "Path", "sink": "CreateFileW"}]}]}
    assert coercion_gadget_finder(data)["counts"]["likely-gadget"] == 1
    assert coercion_gadget_finder(data, treat_unknown_as_self=True)["counts"]["coercion-gadget"] == 1


def test_report_to_dict_edges_and_reaches():
    report = analyze_interface({"opnums": [{
        "opnum": 0, "name": "Op",
        "params": [{"name": "FileName", "ndr_kind": "conformant_string"},
                   {"name": "Flags", "ndr_kind": "ulong"}],
        "forward_reach": [{"param": "FileName", "sink": "CreateFileW", "strips_remote_path": True},
                          {"param": "Flags", "sink": "RegOpenKeyExW"}],
    }]})
    row = report_to_dict(report)["rows"][0]
    assert row["stripped_edges"][0]["strips_remote_path"] is True
    assert row["other_reaches"][0]["sink_kind"] == "registry"


def test_markdown_report_lists_gadgets():
    report = analyze_interface(GADGET)
    md = markdown_report(report, "Title")
    assert md.startswith("# Title")
    assert "EfsRpcOpenFileRaw" in md and "COERCION GADGET" in md
    assert "Boring" not in md  # no-gadget rows are hidden by default
    assert "| Opnum |" in md


def test_markdown_report_can_include_non_gadgets():
    report = analyze_interface(GADGET)
    md = markdown_report(report, "Title", include_non_gadgets=True)
    assert "Boring" in md


def test_markdown_report_handles_no_gadgets():
    report = analyze_interface({"opnums": [{"opnum": 0, "name": "x", "params": [], "forward_reach": []}]})
    md = markdown_report(report, "Nothing")
    assert "No coercion gadgets found." in md


def test_markdown_report_shows_truncation_and_warnings():
    opnums = [{"opnum": i, "name": f"Op{i}",
               "params": [{"name": "FileName", "ndr_kind": "conformant_string"}],
               "forward_reach": [{"param": "FileName", "sink": "CreateFileW"}],
               "impersonation_at_sink": "self"} for i in range(3)]
    report = analyze_interface({"opnums": opnums}, limits=Limits(max_opnums=1))
    md = markdown_report(report, "T")
    assert "at least 3 opnums" in md and "Warning:" in md


def test_markdown_escapes_pipe_and_newline():
    report = analyze_interface({"opnums": [{
        "opnum": 0, "name": "we|ird\nname",
        "params": [{"name": "FileName", "ndr_kind": "conformant_string"}],
        "forward_reach": [{"param": "FileName", "sink": "CreateFileW"}],
        "impersonation_at_sink": "self"}]})
    md = markdown_report(report, "T")
    assert "we\\|ird name" in md


def test_plaintext_report():
    report = analyze_interface(GADGET)
    text = plaintext_report(report, "Title")
    assert "opnum 0 EfsRpcOpenFileRaw" in text and "COERCION GADGET" in text
    assert "confused-deputy" in text


def test_plaintext_report_empty_and_warnings():
    report = analyze_interface({"opnums": []})
    assert "No coercion gadgets found." in plaintext_report(report, "T")
    opnums = [{"opnum": i, "name": "x", "params": [], "forward_reach": []} for i in range(3)]
    trunc = analyze_interface({"opnums": opnums}, limits=Limits(max_opnums=1))
    assert "warning:" in plaintext_report(trunc, "T", include_non_gadgets=True)


BIG_INT = 10 ** 5000  # past CPython's 4300-digit int-to-str limit
BIG_HEX = "0x" + "f" * 5000  # json.loads accepts this as a string, unlike a huge decimal literal


@pytest.mark.parametrize("data", [
    {"opnums": [{"opnum": BIG_HEX, "name": "Op", "params": [], "forward_reach": []}]},
    {"opnums": [{"opnum": BIG_INT, "name": "Op", "params": [], "forward_reach": []}]},
    {"name": BIG_INT, "opnums": []},
    {"uuid": BIG_INT, "opnums": []},
    {"opnums": [{"opnum": 0, "name": BIG_INT, "params": [], "forward_reach": []}]},
    {"opnums": [{"opnum": 0, "params": [{"name": BIG_INT, "ndr_kind": "wstring"}], "forward_reach": []}]},
    {"opnums": [{"opnum": 0, "params": [{"name": "X", "ndr_kind": BIG_INT}], "forward_reach": []}]},
    {"opnums": [{"opnum": 0, "params": [], "forward_reach": [{"param": BIG_INT, "sink": "CreateFileW"}]}]},
    {"opnums": [{"opnum": 0, "params": [], "forward_reach": [{"param": "X", "sink": BIG_INT}]}]},
    {"name": "A" * 100000, "opnums": []},
    {"opnums": [{"opnum": 0, "name": "A" * 100000, "params": [], "forward_reach": []}]},
])
def test_oversize_scalar_fields_raise_parse_error_not_valueerror(data):
    # The orchestrator dict path can carry a programmatically built huge int or
    # an oversized string. Every such field must surface as ParseError, never as
    # the uncaught ValueError that str() raises past the int-to-str digit limit.
    with pytest.raises(ParseError):
        coercion_gadget_finder(data)


@pytest.mark.parametrize("data", [
    {"impersonation_at_sink": BIG_INT, "opnums": []},
    {"opnums": [{"opnum": 0, "impersonation_at_sink": BIG_INT, "params": [], "forward_reach": []}]},
    {"opnums": [{"opnum": 0, "params": [],
                 "forward_reach": [{"param": "X", "sink": "Y", "sink_kind": BIG_INT}]}]},
    {"opnums": [{"opnum": 0, "params": [],
                 "forward_reach": [{"param": "X", "sink": "Y", "impersonation": BIG_INT}]}]},
])
def test_huge_int_in_total_folder_fields_serializes(data):
    # Fields consumed by a total folder (impersonation / sink_kind) fold a huge
    # int to the default rather than raising, and the dict stays serializable.
    result = coercion_gadget_finder(data)
    json.dumps(result)  # must not raise the 4300-digit ValueError


def test_markdown_escapes_interface_name_and_uuid():
    report = analyze_interface({"name": "IF\n# Injected\n| a | b |", "uuid": "c6`81\n# x",
                                "opnums": []})
    md = markdown_report(report, "T")
    assert "\n# Injected" not in md and "\n| a | b |" not in md and "\n# x" not in md
    meta = md.splitlines()[2]
    assert meta.startswith("IF # Injected \\| a \\| b \\|")
    assert meta.count("`") == 2 and "c6'81 # x" in meta
