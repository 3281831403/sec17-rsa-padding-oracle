"""Public acceptance tests for RSA v1.5 padding handling."""

from __future__ import annotations

import pytest

from rsapad import (
    STAGES,
    check_header,
    decode_block,
    decrypt,
    encrypt_block,
    load_key,
    pad,
    profile,
    scan_padding,
)

N = 0xA7C3D0E508432FC9CD9DB0E4B9A169553BFAFA14FCAF1BCDE6DFA3D1E105E0EE03D6C6DD12205399899C6043DD92751A318DE92C784AA1D01326F34D17C94651
E = 65537
D = 0x127729AF83ECCD3E439D0742EDB1B803D331C943F51A1B0FDB4923616F08B41CA01BB44BDD5185E4B1CE01163E5C2C0E95745FD7D26D5016EDF858E9D881BCFF
KEY = load_key({"rsa": {"n": N, "e": E, "d": D}})


def mk(header=b"\x00\x02", ps=b"\xaa" * 56, msg=b"hello"):
    return header + ps + b"\x00" + msg


def wrap(block):
    return encrypt_block(KEY, block)


def test_valid_block_round_trips():
    block = pad(KEY, "68656c6c6f", "ab" * 56)
    state = decrypt(KEY, wrap(block))
    assert state["state"] == "ok" and state["message"] == "68656c6c6f"
    assert state["work"] == KEY["k"] + 5
    assert profile()["stages"] == list(STAGES)


def test_padding_floor_is_eight_bytes():
    tight = mk(ps=b"\xab" * 8, msg=b"\x11" * 53)
    assert decrypt(KEY, wrap(tight))["state"] == "ok"
    short = mk(ps=b"\xac" * 7, msg=b"\x11" * 54)
    assert decrypt(KEY, wrap(short))["state"] == "rejected"


def test_header_must_be_encryption_type_and_message_non_empty():
    signing = mk(header=b"\x00\x01")
    assert decrypt(KEY, wrap(signing))["state"] == "rejected"
    empty = b"\x00\x02" + b"\xad" * 61 + b"\x00"
    assert len(empty) == KEY["k"]
    assert decrypt(KEY, wrap(empty))["state"] == "rejected"


def test_separator_is_the_first_zero_after_the_third_byte():
    masked = b"\x00\x02" + b"\xaa" * 4 + b"\x00" + b"\xbb" * 20 + b"\x00" + b"\xcc" * 36
    assert len(masked) == KEY["k"]
    assert decrypt(KEY, wrap(masked))["state"] == "rejected"
    solid = b"\x00\x02" + b"\xaa" * 62
    assert decrypt(KEY, wrap(solid))["state"] == "rejected"


def test_failure_shape_is_uniform():
    samples = [
        wrap(b"\x00\x03" + b"\xaa" * 56 + b"\x00" + b"hello"),
        wrap(b"\x00\x02" + b"\xaa" * 4 + b"\x00" + b"x" * 57),
        wrap(b"\x00\x02" + b"\xaa" * 61 + b"\x00"),
        wrap(b"\x00\x02" + b"\xaa" * 62),
    ]
    for ciphertext in samples:
        state = decrypt(KEY, ciphertext)
        assert set(state) == {"state", "reason", "work"}
        assert state["reason"] == "invalid" and state["work"] == KEY["k"] + 5

    good = wrap(mk())
    assert decrypt(KEY, good + N)["state"] == "rejected"
    with pytest.raises(ValueError):
        load_key({"rsa": {"n": N + 1, "e": E, "d": D}})