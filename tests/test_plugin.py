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


# --- background task, cancellation, truncation visibility, unreadable metadata ---------------------------------

import functools  # noqa: E402

from coercion_gadget_finder.core.gadget import analyze_interface as _core_analyze  # noqa: E402
from coercion_gadget_finder.core.model import Limits  # noqa: E402

MANY = {"name": "MS-EFSR", "opnums": [dict(GADGET["opnums"][0], opnum=i) for i in range(5)]}


def _cap(monkeypatch, max_opnums=2):
    monkeypatch.setattr(plugin, "analyze_interface",
                        functools.partial(_core_analyze, limits=Limits(max_opnums=max_opnums)))


def test_commands_run_in_a_cancellable_background_task(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    assert plugin.cmd_analyze_file(binaryninja.BinaryView())["gadget_opnums"] == [0, 1, 2, 3, 4]
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, MANY)
    plugin.cmd_analyze_metadata(bv)
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    binaryninja.queue_response("save", str(tmp_path / "out.json"))
    plugin.cmd_export_json(binaryninja.BinaryView())
    assert len(binaryninja.TASKS) == 3
    for task in binaryninja.TASKS:
        assert task.can_cancel and task.started and task.finished
        assert task.progress_history[-1].endswith("analyzed 5 of 5 opnum(s)")


def test_prompts_run_before_the_task(tmp_path):
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None  # destination cancelled
    assert binaryninja.TASKS == []


def test_cancelled_task_shows_no_report_and_writes_nothing(tmp_path):
    binaryninja.CANCEL_TASKS = True
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    assert plugin.cmd_analyze_file(bv) is None
    assert bv.reports == [] and binaryninja.MESSAGES == []
    out = tmp_path / "out.json"
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_json(bv) is None and not out.exists()
    assert any("cancelled" in text for _lvl, text, _log in binaryninja.LOG)
    assert not any(level == "error" for level, _text, _log in binaryninja.LOG)


def test_error_inside_the_task_is_reported(tmp_path):
    binaryninja.UI_ENABLED = True
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    binaryninja.queue_response("open", str(path))
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None
    assert any(level == "error" for level, _text, _log in binaryninja.LOG)
    assert binaryninja.MESSAGES and binaryninja.MESSAGES[-1][3] == binaryninja.MessageBoxIcon.ErrorIcon


def test_truncation_is_logged_at_warn_and_summarized_as_at_least(tmp_path, monkeypatch):
    _cap(monkeypatch)
    plugin.register()
    binaryninja.Settings().set_bool("coercion_gadget_finder.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    result = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert result["truncated"] and result["opnums_analyzed"] == 2
    warns = [text for level, text, _log in binaryninja.LOG if level == "warn"]
    assert any("at least 5" in text for text in warns)
    assert "at least 5 opnums present; 2 analyzed" in binaryninja.MESSAGES[-1][1]


def test_report_warnings_are_logged_at_warn(tmp_path):
    data = {"opnums": [dict(GADGET["opnums"][0], opnum="bad")]}
    binaryninja.queue_response("open", _write(tmp_path, data))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert any(level == "warn" and "is not a non-negative integer" in text
               for level, text, _log in binaryninja.LOG)


def test_export_logs_truncation_at_warn(tmp_path, monkeypatch):
    _cap(monkeypatch)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    out = tmp_path / "out.json"
    binaryninja.queue_response("save", str(out))
    plugin.cmd_export_json(binaryninja.BinaryView())
    assert json.loads(out.read_text(encoding="utf-8"))["truncated"]
    assert any(level == "warn" and "at least 5" in text for level, text, _log in binaryninja.LOG)
    assert "at least 5 opnums present; 2 analyzed" in binaryninja.MESSAGES[-1][1]


def test_unreadable_metadata_is_not_reported_as_absent():
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, "{not json")
    assert plugin.cmd_analyze_metadata(bv) is None
    text = binaryninja.MESSAGES[-1][1]
    assert "unreadable" in text and "no interface data" not in text
    assert any(level == "warn" and "unreadable" in t for level, t, _log in binaryninja.LOG)


def test_metadata_stored_as_bytes_is_analyzed():
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, json.dumps(GADGET).encode("utf-8"))
    assert plugin.cmd_analyze_metadata(bv)["gadget_opnums"] == [0]


def test_export_write_failure_shows_the_path(tmp_path):
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, GADGET))
    out = tmp_path / "missing-folder" / "report.json"
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None
    text = binaryninja.MESSAGES[-1][1]
    assert text.startswith(f"could not write {out}:") and "details are in the log" not in text
    assert any(level == "error" and "could not write" in t for level, t, _log in binaryninja.LOG)
