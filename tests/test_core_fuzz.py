"""Seeded fuzzing: the public surface returns a JSON-serializable dict or raises ParseError, never anything else.

The analyzer takes structured data, not bytes, so the fuzzer builds arbitrary
JSON-compatible values (and mutates a valid seed) and feeds them in. The only
tolerated failure is the plugin's own ParseError (LimitError is a subclass); any
other exception, a hang, or an unbounded result is a defect.
"""

from __future__ import annotations

import json
import random

import pytest

from coercion_gadget_finder.core.errors import ParseError
from coercion_gadget_finder.core.gadget import analyze_interface
from coercion_gadget_finder.core.model import Limits
from coercion_gadget_finder.core.params import classify_param, normalize_ndr_kind
from coercion_gadget_finder.core.reach import classify_sink
from coercion_gadget_finder.core.report import coercion_gadget_finder
from coercion_gadget_finder.core.state import parse_impersonation

MUTATIONS = 2500
_SMALL = Limits(max_opnums=64, max_params=32, max_reaches=32, max_name_len=256)

_ATOMS = [
    None, True, False, 0, 1, -1, 7, 0x7fffffff, 3.5, "", "FileName", "Path", "0x5", "self", "client",
    "CreateFileW", "RegOpenKeyExW", "conformant_string", "ulong", "context_handle", "\n", "a|b", "A" * 300,
    "unc", "share", "store", "location",
    # Oversized scalars that bypass json's literal guard on the orchestrator dict
    # path: a huge int (past CPython's 4300-digit int-to-str limit), its
    # negation, a huge hex-string int, and an over-length plain string. The
    # analyzer must fold or reject these, never crash str() with a ValueError.
    10 ** 5000, -(10 ** 5000), "0x" + "f" * 5000, "A" * 20000,
]
_KEYS = ["opnum", "name", "params", "forward_reach", "impersonation_at_sink", "ndr_kind", "param", "sink",
         "sink_kind", "strips_remote_path", "impersonation", "name", "uuid", "junk", "0"]


def _value(rng: random.Random, depth: int):
    if depth <= 0 or rng.random() < 0.45:
        return rng.choice(_ATOMS)
    if rng.random() < 0.5:
        return [_value(rng, depth - 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(_KEYS): _value(rng, depth - 1) for _ in range(rng.randint(0, 4))}


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 6)):
        if not chars:
            break
        index = rng.randrange(len(chars))
        action = rng.random()
        if action < 0.4:
            chars[index] = rng.choice("{}[]\":,0917abctrunefls \\")
        elif action < 0.7:
            chars.insert(index, rng.choice("{}[]\":,0917abct "))
        else:
            chars.pop(index)
    return "".join(chars)


SEED = {
    "name": "MS-EFSR",
    "uuid": "c681d488",
    "impersonation_at_sink": "self",
    "opnums": [
        {"opnum": 0, "name": "EfsRpcOpenFileRaw",
         "params": [{"name": "FileName", "ndr_kind": "conformant_varying_string"},
                    {"name": "Flags", "ndr_kind": "ulong"}],
         "forward_reach": [{"param": "FileName", "sink": "CreateFileW", "strips_remote_path": False}],
         "impersonation_at_sink": "self"},
    ],
}


def _check_result(result) -> None:
    assert isinstance(result, dict)
    text = json.dumps(result)  # must round-trip
    assert isinstance(json.loads(text), dict)
    assert len(result["rows"]) <= _SMALL.max_opnums


def test_fuzz_random_values_only_raise_parse_error():
    rng = random.Random(0xC0E)
    for _ in range(MUTATIONS):
        candidate = _value(rng, depth=4)
        try:
            result = coercion_gadget_finder(candidate, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)


def test_fuzz_mutated_seed_json():
    rng = random.Random(0x6AD9E7)
    seed_text = json.dumps(SEED)
    checked = 0
    for _ in range(MUTATIONS):
        try:
            data = json.loads(_mutate(rng, seed_text))
        except ValueError:
            continue
        try:
            result = coercion_gadget_finder(data, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)
        checked += 1
    assert checked > 0


def test_fuzz_parsers_do_not_raise_other_errors():
    rng = random.Random(0x5111)
    for _ in range(MUTATIONS):
        atom = rng.choice(_ATOMS)
        other = rng.choice(_ATOMS)
        # classify_sink / parse_impersonation / normalize_ndr_kind never raise
        classify_sink(atom, other)
        parse_impersonation(atom)
        normalize_ndr_kind(atom)
        # classify_param only raises ParseError (oversized name)
        try:
            classify_param(atom, other, max_name_len=64)
        except ParseError:
            pass


def test_deeply_nested_opnum_values_are_bounded():
    nested = {"opnums": [{"opnum": 0, "name": "x", "params": [{"name": ["deep"], "ndr_kind": {"k": "v"}}],
                          "forward_reach": [{"param": {"a": 1}, "sink": [1, 2, 3]}]}]}
    result = coercion_gadget_finder(nested, limits=_SMALL)
    assert isinstance(result, dict) and len(result["rows"]) == 1
