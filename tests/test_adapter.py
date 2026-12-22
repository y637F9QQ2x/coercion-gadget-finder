"""Tests for the Binary Ninja glue (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja
import pytest

from coercion_gadget_finder import bn_adapter as adapter
from coercion_gadget_finder.core.errors import ParseError


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "unknown"):
        adapter.log(level, f"m-{level}")
    levels = [entry[0] for entry in binaryninja.LOG]
    assert levels == ["debug", "info", "warn", "error", "info"]  # unknown falls back to info
    assert all(entry[2] == adapter.LOGGER_NAME for entry in binaryninja.LOG)


def test_ui_enabled():
    assert adapter.ui_enabled() is False
    binaryninja.UI_ENABLED = True
    assert adapter.ui_enabled() is True


def test_ui_enabled_survives_probe_failure(monkeypatch):
    monkeypatch.setattr(binaryninja, "core_ui_enabled", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.ui_enabled() is False


def test_show_message_headless_is_silent():
    adapter.show_message("T", "hello")
    assert binaryninja.MESSAGES == []


@pytest.mark.parametrize("kwargs, icon", [
    ({}, binaryninja.MessageBoxIcon.InformationIcon),
    ({"warning": True}, binaryninja.MessageBoxIcon.WarningIcon),
    ({"error": True}, binaryninja.MessageBoxIcon.ErrorIcon),
])
def test_show_message_in_ui(kwargs, icon):
    binaryninja.UI_ENABLED = True
    adapter.show_message("T", "hello", **kwargs)
    assert binaryninja.MESSAGES[-1][3] == icon


def test_show_report_logs_when_headless():
    adapter.show_report(binaryninja.BinaryView(), "T", "# md", "plain")
    assert any("plain" in entry[1] for entry in binaryninja.LOG)


def test_show_report_in_ui():
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    adapter.show_report(bv, "T", "# md", "plain")
    assert bv.reports == [("T", "# md", "plain")]


def test_load_interface_file(tmp_path):
    path = tmp_path / "iface.json"
    path.write_text(json.dumps({"opnums": []}), encoding="utf-8")
    assert adapter.load_interface_file(str(path)) == {"opnums": []}


def test_load_interface_file_missing():
    with pytest.raises(ParseError):
        adapter.load_interface_file("does-not-exist-12345.json")


def test_load_interface_file_too_large(tmp_path, monkeypatch):
    path = tmp_path / "big.json"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(adapter, "MAX_FILE_BYTES", 1)
    with pytest.raises(ParseError):
        adapter.load_interface_file(str(path))


def test_load_interface_file_bad_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_interface_file(str(path))


def test_load_interface_file_not_an_object(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_interface_file(str(path))


def test_interface_from_metadata_dict():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, {"opnums": []})
    assert adapter.interface_from_metadata(bv) == {"opnums": []}


def test_interface_from_metadata_json_string():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, json.dumps({"opnums": []}))
    assert adapter.interface_from_metadata(bv) == {"opnums": []}


def test_interface_from_metadata_bad_string_is_none():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, "{not json")
    assert adapter.interface_from_metadata(bv) is None


def test_interface_from_metadata_absent_or_broken():
    assert adapter.interface_from_metadata(binaryninja.BinaryView()) is None
    assert adapter.interface_from_metadata(object()) is None
    bv = binaryninja.BinaryView()
    bv.metadata_error = RuntimeError("backend down")
    assert adapter.interface_from_metadata(bv) is None


def test_interface_from_metadata_non_string_non_dict():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, 42)
    assert adapter.interface_from_metadata(bv) is None


def test_write_json(tmp_path):
    out = tmp_path / "out.json"
    adapter.write_json(str(out), '{"a": 1}\n')
    assert out.read_text(encoding="utf-8") == '{"a": 1}\n'


def test_read_interface_metadata_distinguishes_absent_from_unreadable():
    bv = binaryninja.BinaryView()
    assert adapter.read_interface_metadata(bv) == (None, None)
    assert not any(level == "warn" for level, _text, _log in binaryninja.LOG)
    bv.store_metadata(adapter.METADATA_KEY, "{not json")
    data, problem = adapter.read_interface_metadata(bv)
    assert data is None and "not valid JSON" in problem
    assert any(level == "warn" and adapter.METADATA_KEY in text for level, text, _log in binaryninja.LOG)


def test_read_interface_metadata_decodes_bytes():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, json.dumps({"opnums": []}).encode("utf-8"))
    assert adapter.read_interface_metadata(bv) == ({"opnums": []}, None)
    assert adapter.interface_from_metadata(bv) == {"opnums": []}


@pytest.mark.parametrize("value, fragment", [
    (b"\xff\xfe{", "UTF-8"),
    (b"[1, 2]", "JSON object"),
    (42, "found int"),
    ([1, 2], "found list"),
])
def test_read_interface_metadata_unreadable_values_warn(value, fragment):
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, value)
    data, problem = adapter.read_interface_metadata(bv)
    assert data is None and fragment in problem
    assert adapter.interface_from_metadata(bv) is None
    assert any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_read_interface_metadata_backend_failure_is_unreadable():
    bv = binaryninja.BinaryView()
    bv.metadata_error = RuntimeError("backend down")
    data, problem = adapter.read_interface_metadata(bv)
    assert data is None and "backend down" in problem
    assert any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_write_json_failure_names_the_path(tmp_path):
    out = tmp_path / "missing-folder" / "out.json"
    with pytest.raises(ParseError) as caught:
        adapter.write_json(str(out), "{}\n")
    assert str(caught.value).startswith(f"could not write {out}:")
    assert not out.exists()
