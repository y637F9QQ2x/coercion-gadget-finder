"""Tests for the centralized scalar coercion (bounds against the int-to-str limit).

These lock in the fix for the audit findings: a caller-supplied scalar that is
an arbitrarily large integer (which bypasses ``json``'s own literal guard on the
orchestrator dict path) must never crash ``str()`` with a ``ValueError``. A
structural field rejects it with ``ParseError``; a total folder folds it to the
empty string.
"""

from __future__ import annotations

import pytest

from coercion_gadget_finder.core.coerce import bounded_text, fold_text, opt_int
from coercion_gadget_finder.core.errors import ParseError

BIG_INT = 10 ** 5000  # ~16600 bits, far past CPython's 4300-digit str() limit
BIG_HEX = "0x" + "f" * 5000  # a hex string int() decodes without the base-10 guard


def test_bounded_text_scalars():
    assert bounded_text(None, 4096) == ""
    assert bounded_text(True, 4096) == ""
    assert bounded_text(False, 4096) == ""
    assert bounded_text(["x"], 4096) == ""
    assert bounded_text({"a": 1}, 4096) == ""
    assert bounded_text((1, 2), 4096) == ""
    assert bounded_text({1, 2}, 4096) == ""
    assert bounded_text(b"bytes", 4096) == ""
    assert bounded_text(bytearray(b"x"), 4096) == ""
    assert bounded_text("FileName", 4096) == "FileName"
    assert bounded_text(7, 4096) == "7"
    assert bounded_text(0, 4096) == "0"
    assert bounded_text(3.5, 4096) == "3.5"


def test_bounded_text_rejects_oversize_string():
    with pytest.raises(ParseError):
        bounded_text("A" * 20, 8)


def test_bounded_text_rejects_huge_int_without_crashing():
    with pytest.raises(ParseError):
        bounded_text(BIG_INT, 4096)
    # The guard triggers on the digit bound, never by attempting str() first.
    with pytest.raises(ParseError):
        bounded_text(-BIG_INT, 4096)


def test_fold_text_is_total():
    assert fold_text(None) == ""
    assert fold_text(True) == ""
    assert fold_text(["x"]) == ""
    assert fold_text(b"x") == ""
    assert fold_text("self") == "self"
    assert fold_text(123) == "123"
    assert fold_text(BIG_INT) == ""  # folded, not raised
    assert fold_text("A" * 10, max_len=4) == ""  # over length folds to empty
    assert fold_text("ok", max_len=4) == "ok"


def test_opt_int_accepts_and_bounds():
    assert opt_int(None) is None
    assert opt_int(True) is None
    assert opt_int(False) is None
    assert opt_int(["x"]) is None
    assert opt_int(7) == 7
    assert opt_int(-3) == -3
    assert opt_int("0x7") == 7
    assert opt_int("42") == 42
    assert opt_int("  0X1F  ") == 31
    assert opt_int("not-an-int") is None
    assert opt_int("0xZZ") is None


def test_opt_int_rejects_huge_values():
    with pytest.raises(ParseError):
        opt_int(BIG_INT)
    with pytest.raises(ParseError):
        opt_int(BIG_HEX)  # the hex path has no base-10 digit guard of its own


def test_opt_int_respects_custom_bound():
    assert opt_int(123456, max_len=6) == 123456
    with pytest.raises(ParseError):
        opt_int(10 ** 20, max_len=6)


# --- the bound also honors the interpreter's own int-to-str digit limit ---------------------------------------

_HAS_DIGIT_LIMIT = hasattr(__import__("sys"), "set_int_max_str_digits")


@pytest.fixture
def low_digit_limit():
    import sys

    if not _HAS_DIGIT_LIMIT:
        pytest.skip("interpreter has no int-to-str digit limit")
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        yield
    finally:
        sys.set_int_max_str_digits(previous)


def test_lowered_interpreter_limit_never_escapes_as_value_error(low_digit_limit):
    from coercion_gadget_finder.core.gadget import analyze_interface

    value = 10 ** 1000  # within the default 4096 bound, past the lowered 640-digit limit
    with pytest.raises(ParseError):
        bounded_text(value, 4096)
    with pytest.raises(ParseError):
        opt_int(value, 4096)
    assert fold_text(value) == ""
    for field in ("name", "uuid"):
        with pytest.raises(ParseError):
            analyze_interface({field: value, "opnums": []})
    with pytest.raises(ParseError):
        analyze_interface({"opnums": [{"opnum": value, "params": [], "forward_reach": []}]})
    with pytest.raises(ParseError):
        analyze_interface({"opnums": [{"opnum": 0, "params": [],
                                       "forward_reach": [{"param": "p", "sink": value}]}]})
    assert bounded_text(10 ** 100, 4096) == str(10 ** 100)  # small ints still render


def test_large_max_name_len_never_escapes_as_value_error():
    import sys

    from coercion_gadget_finder.core.gadget import analyze_interface
    from coercion_gadget_finder.core.model import Limits

    if not _HAS_DIGIT_LIMIT or not sys.get_int_max_str_digits():
        pytest.skip("interpreter has no int-to-str digit limit in force")
    value = 10 ** 9000  # bit_length // 3 + 1 is under 10000 but past the interpreter limit
    with pytest.raises(ParseError):
        bounded_text(value, 10000)
    with pytest.raises(ParseError):
        opt_int(value, 10000)
    assert fold_text(value, 10000) == ""
    with pytest.raises(ParseError):
        analyze_interface({"name": value, "opnums": []}, limits=Limits(max_name_len=10000))


def test_disabled_interpreter_limit_uses_max_len_only():
    import sys

    if not _HAS_DIGIT_LIMIT:
        pytest.skip("interpreter has no int-to-str digit limit")
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        assert bounded_text(10 ** 5000, 6000) == str(10 ** 5000)
    finally:
        sys.set_int_max_str_digits(previous)
