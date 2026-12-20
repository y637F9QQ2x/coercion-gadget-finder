"""Tests for the exception types."""

from __future__ import annotations

import pytest

from coercion_gadget_finder.core.errors import CoercionError, LimitError, ParseError


def test_parse_error_without_where():
    exc = ParseError("bad input")
    assert exc.where is None and exc.message == "bad input"
    assert str(exc) == "bad input"
    assert isinstance(exc, CoercionError)


def test_parse_error_with_where():
    exc = ParseError("bad param", where="opnum 3")
    assert exc.where == "opnum 3"
    assert str(exc) == "bad param (at opnum 3)"


def test_limit_error_is_a_parse_error():
    exc = LimitError("too many", where="opnum 1")
    assert isinstance(exc, ParseError)
    assert str(exc) == "too many (at opnum 1)"


def test_errors_can_be_raised_and_caught():
    with pytest.raises(ParseError):
        raise LimitError("cap")
    with pytest.raises(CoercionError):
        raise ParseError("x")
