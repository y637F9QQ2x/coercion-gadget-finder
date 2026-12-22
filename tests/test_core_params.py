"""Tests for parameter classification."""

from __future__ import annotations

import pytest

from coercion_gadget_finder.core.errors import ParseError
from coercion_gadget_finder.core.model import ParamCategory
from coercion_gadget_finder.core.params import classify_param, normalize_ndr_kind


def test_normalize_ndr_kind_folds_variants():
    assert normalize_ndr_kind("FC_CSTRING") == "cstring"
    assert normalize_ndr_kind("LPWSTR") == "lpwstr"
    assert normalize_ndr_kind("  Conformant Varying String  ") == "conformant_varying_string"
    assert normalize_ndr_kind(None) == ""
    assert normalize_ndr_kind(123) == "123"


@pytest.mark.parametrize("name, category", [
    ("UncPath", ParamCategory.UNC),
    ("ShareName", ParamCategory.SHARE),
    ("StoreLocation", ParamCategory.LOCATION),
    ("CertStore", ParamCategory.STORE),
    ("FilePath", ParamCategory.PATH),
    ("FileName", ParamCategory.FILE),
    ("Directory", ParamCategory.FILE),
    ("hKey", ParamCategory.HANDLE),
    ("Flags", ParamCategory.OTHER),
])
def test_name_categories(name, category):
    info = classify_param(name, "conformant_string")
    assert info.category == category


def test_path_bearing_requires_a_string_or_unknown_ndr():
    assert classify_param("FileName", "conformant_string").path_bearing
    assert classify_param("FileName", "").path_bearing  # unknown NDR, name suggests a path
    assert classify_param("FileName", "unknown_descriptor").path_bearing
    # a scalar NDR vetoes a path name (a ULONG PathId is not a path)
    assert not classify_param("PathId", "ulong").path_bearing
    assert not classify_param("FileHandle", "context_handle").path_bearing


def test_system_handle_detection():
    assert classify_param("hStore", "context_handle").system_handle
    assert classify_param("Binding", "handle_t").system_handle
    assert classify_param("Thing", "ndr_context_handle").system_handle
    assert not classify_param("FileName", "conformant_string").system_handle


def test_handle_named_argument_is_a_handle_not_a_path():
    info = classify_param("FileHandle", "lpwstr")
    assert info.category == ParamCategory.HANDLE
    assert not info.path_bearing and info.system_handle


def test_string_ndr_keeps_a_path_name_path_bearing():
    info = classify_param("SharePath", "conformant_varying_string")
    assert info.path_bearing and info.category == ParamCategory.SHARE


def test_other_name_is_not_path_bearing_even_with_string_ndr():
    info = classify_param("Comment", "conformant_string")
    assert info.category == ParamCategory.OTHER and not info.path_bearing


def test_oversized_name_raises():
    with pytest.raises(ParseError):
        classify_param("A" * 20, "string", max_name_len=8)


def test_none_name_is_empty_other():
    info = classify_param(None, None)
    assert info.name == "" and info.category == ParamCategory.OTHER and not info.path_bearing


@pytest.mark.parametrize("kind", ["FC_C_WSTRING", "FC_C_CSTRING", "FC_CSTRING", "FC_WSTRING", "FC_BSTRING",
                                  "FC_C_BSTRING", "FC_SSTRING", "FC_C_SSTRING"])
def test_ndr_string_format_characters_carry_a_path(kind):
    info = classify_param("FileName", kind)
    assert info.path_bearing and not info.system_handle


@pytest.mark.parametrize("kind", ["FC_BIND_CONTEXT", "FC_BIND_PRIMITIVE", "FC_BIND_GENERIC", "FC_AUTO_HANDLE",
                                  "FC_CALLBACK_HANDLE"])
def test_ndr_handle_format_characters_are_handles(kind):
    info = classify_param("hShare", kind)
    assert info.system_handle and not info.path_bearing


@pytest.mark.parametrize("kind", ["FC_USMALL", "FC_WCHAR", "FC_ENUM32", "FC_UINT3264", "FC_ERROR_STATUS_T",
                                  "FC_IGNORE"])
def test_ndr_scalar_format_characters_veto_a_path_name(kind):
    assert not classify_param("FileCount", kind).path_bearing
    assert not classify_param("dwShareMode", kind).path_bearing
