"""Tests for the plugin commands and option reading (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja

from coercion_gadget_finder import plugin

GADGET = {
    "name": "MS-EFSR", "uuid": "c681d488", "impersonation_at_sink": "self",
    "opnums": [{"opnum": 0, "name": "EfsRpcOpenFileRaw",
                "params": [{"name": "FileName", "ndr_kind": "conformant_string"}],
                "forward_reach": [{"param": "FileName", "sink": "CreateFileW"}]}],
}


def _write(tmp_path, data):
    path = tmp_path / "iface.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_analyze_file_shows_report(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    result = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert result["gadget_opnums"] == [0]
    assert any("coercion gadget" in text for _lvl, text, _log in binaryninja.LOG)


def test_analyze_file_cancelled_returns_none():
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None


def test_analyze_file_bad_json_is_handled(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    binaryninja.queue_response("open", str(path))
    wrapped = plugin._safe(plugin.cmd_analyze_file)
    assert wrapped(binaryninja.BinaryView()) is None
    assert any(level == "error" for level, _text, _log in binaryninja.LOG)


def test_analyze_metadata(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, GADGET)
    result = plugin.cmd_analyze_metadata(bv)
    assert result["gadget_opnums"] == [0]


def test_analyze_metadata_missing():
    assert plugin.cmd_analyze_metadata(binaryninja.BinaryView()) is None
    assert any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_export_json_writes_file(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    out = tmp_path / "report.json"
    binaryninja.queue_response("save", str(out))
    returned = plugin.cmd_export_json(binaryninja.BinaryView())
    assert returned == str(out)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["gadget_opnums"] == [0]


def test_export_json_cancel_source():
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_export_json_cancel_destination(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_report_shows_markdown_in_ui(tmp_path):
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView("target.dll")
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    plugin.cmd_analyze_file(bv)
    assert bv.reports and "EfsRpcOpenFileRaw" in bv.reports[0][1]
    assert bv.reports[0][0] == "Coercion Gadget Finder: target.dll"


def test_report_without_show_setting_uses_message(tmp_path):
    plugin.register()
    binaryninja.Settings().set_bool("coercion_gadget_finder.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert binaryninja.MESSAGES  # a summary message box, not a report window


def test_options_from_settings_defaults():
    options = plugin.Options.from_settings()
    assert options == plugin.Options(show_report=True, include_non_gadgets=False, treat_unknown_as_self=False)


def test_options_from_settings_reads_values():
    plugin.register()
    settings = binaryninja.Settings()
    settings.set_bool("coercion_gadget_finder.includeNonGadgets", True)
    settings.set_bool("coercion_gadget_finder.treatUnknownImpersonationAsSelf", True)
    options = plugin.Options.from_settings()
    assert options.include_non_gadgets and options.treat_unknown_as_self


def test_options_from_settings_survives_backend_failure():
    binaryninja.Settings.fail_reads = True
    plugin.register()
    assert plugin.Options.from_settings() == plugin.Options()


def test_title_for_handles_missing_file():
    class Broken:
        @property
        def file(self):
            raise RuntimeError("no file")

    assert plugin._title_for(Broken()) == "Coercion Gadget Finder"
    assert plugin._title_for(binaryninja.BinaryView("a/b/c.bin")) == "Coercion Gadget Finder: c.bin"
