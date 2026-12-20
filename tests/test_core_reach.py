"""Tests for sink classification and UNC-capability."""

from __future__ import annotations

import pytest

from coercion_gadget_finder.core.model import SinkKind
from coercion_gadget_finder.core.reach import classify_sink, is_unc_capable


@pytest.mark.parametrize("name, kind", [
    ("CreateFileW", SinkKind.FILESYSTEM),
    ("CreateFileA", SinkKind.FILESYSTEM),
    ("MoveFileExW", SinkKind.FILESYSTEM),
    ("CreateFile2", SinkKind.FILESYSTEM),
    ("NtCreateFile", SinkKind.FILESYSTEM),
    ("WNetAddConnection2W", SinkKind.UNC),
    ("RegConnectRegistryW", SinkKind.UNC),
    ("CertOpenStore", SinkKind.CERTIFICATE),
    ("LoadLibraryExW", SinkKind.LOADLIBRARY),
    ("RegOpenKeyExW", SinkKind.REGISTRY),
    ("TotallyUnknownSink", SinkKind.OTHER),
])
def test_classify_sink_by_name(name, kind):
    assert classify_sink(name) == kind


def test_namespace_and_module_prefixes_are_stripped():
    assert classify_sink("kernel32!CreateFileW") == SinkKind.FILESYSTEM
    assert classify_sink("ns::CreateFileW") == SinkKind.FILESYSTEM
    assert classify_sink("api-ms.CreateFileW") == SinkKind.FILESYSTEM


def test_declared_kind_wins_when_known():
    assert classify_sink("WhateverName", "certificate") == SinkKind.CERTIFICATE
    assert classify_sink("WhateverName", "FILESYSTEM") == SinkKind.FILESYSTEM
    # an unknown declared kind falls back to the name table
    assert classify_sink("CreateFileW", "nonsense") == SinkKind.FILESYSTEM
    assert classify_sink("Unknown", "nonsense") == SinkKind.OTHER


def test_is_unc_capable():
    assert is_unc_capable(SinkKind.FILESYSTEM)
    assert is_unc_capable(SinkKind.UNC)
    assert is_unc_capable(SinkKind.CERTIFICATE)
    assert is_unc_capable(SinkKind.LOADLIBRARY)
    assert not is_unc_capable(SinkKind.REGISTRY)
    assert not is_unc_capable(SinkKind.OTHER)


def test_empty_and_none_names():
    assert classify_sink("") == SinkKind.OTHER
    assert classify_sink(None) == SinkKind.OTHER
