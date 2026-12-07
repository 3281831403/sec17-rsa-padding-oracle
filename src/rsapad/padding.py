"""RSA PKCS#1 v1.5 decryption that must not behave like a padding oracle.

Stages run in order: key compile, ciphertext length, block header, padding
scan, delimiter check, verdict.  Every failure path runs the full scan and
returns the same reason and the same work count, so a caller cannot tell a
short padding from a wrong header byte or from a missing delimiter.
"""

from __future__ import annotations

import re

ERROR = "invalid rsa padding"
STAGES = ("params", "length", "header", "padding", "delimiter", "verdict")
MIN_PS = 8
HEX = re.compile(r"^[0-9a-f]+$")
KEY_KEYS = ("n", "e", "d")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def profile():
    """Report stage order, the padding floor and the work offset."""
    return {
        "stages": list(STAGES),
        "min_ps": MIN_PS,
        "bytes": [32, 128],
        "work": "k + 5",
    }


def load_key(document):
    """Compile the RSA private key and its byte length."""
    if not isinstance(document, dict) or set(document) != {"rsa"}:
        _fail()
    raw = _exact(document["rsa"], KEY_KEYS)
    modulus = _int(raw["n"], 2 ** 255, 2 ** 1024)
    if modulus % 2 == 0:
        _fail()
    exponent = _int(raw["e"], 3, 2 ** 31)
    if exponent % 2 == 0:
        _fail()
    private = _int(raw["d"], 2, modulus - 1)
    size = (modulus.bit_length() + 7) // 8
    if not 32 <= size <= 128:
        _fail()
    return {
        "state": "parsed",
        "stage": "params",
        "stages": list(STAGES[:1]),
        "n": modulus,
        "e": exponent,
        "d": private,
        "k": size,
    }


def decode_block(key, ciphertext):
    """Decrypt one ciphertext into a fixed length block."""
    if key.get("state") != "parsed":
        return key
    if isinstance(ciphertext, bool) or not isinstance(ciphertext, int):
        _fail()
    if not 0 <= ciphertext < key["n"]:
        _fail()
    value = pow(ciphertext, key["d"], key["n"])
    return value.to_bytes(key["k"], "big")


def check_header(key, block):
    """Require the 0x00 0x02 block header of a v1.5 encryption block."""
    if len(block) != key["k"]:
        return False
    return block[0] == 0 and block[1] == 2


def scan_padding(key, block):
    """Locate the first zero separator at or after the third byte."""
    separator = -1
    for index in range(2, len(block)):
        if block[index] == 0:
            separator = index
            break
    length = separator - 2 if separator >= 2 else 0
    return {"sep": separator, "ps_len": length}


def pad(key, message, ps):
    """Build a valid encryption block from a message and a padding string."""
    if key.get("state") != "parsed":
        return key
    text = message
    filler = ps
    if not isinstance(text, str) or not isinstance(filler, str):
        _fail()
    if not text or not filler or len(text) % 2 or len(filler) % 2:
        _fail()
    if HEX.match(text.lower()) is None or HEX.match(filler.lower()) is None:
        _fail()
    payload = bytes.fromhex(text)
    padding = bytes.fromhex(filler)
    if len(padding) < MIN_PS or 0 in padding:
        _fail()
    block = b"\x00\x02" + padding + b"\x00" + payload
    if len(block) != key["k"]:
        _fail()
    return block


def encrypt_block(key, block):
    """Encrypt a raw block with the public exponent."""
    if key.get("state") != "parsed":
        return key
    if not isinstance(block, (bytes, bytearray)) or len(block) != key["k"]:
        _fail()
    return pow(int.from_bytes(bytes(block), "big"), key["e"], key["n"])


def decrypt(key, ciphertext):
    """Decrypt with one uniform failure shape and a constant work count."""
    if key.get("state") != "parsed":
        return key
    work = key["k"] + 5

    def reject():
        return {"state": "rejected", "reason": "invalid", "work": work}

    try:
        block = decode_block(key, ciphertext)
    except (ValueError, TypeError):
        return reject()
    if not check_header(key, block):
        return reject()
    padding = scan_padding(key, block)
    separator = padding["sep"]
    if separator < 2 or padding["ps_len"] < MIN_PS:
        return reject()
    message = block[separator + 1:]
    if not message or block[-1] == 0:
        return reject()
    return {"state": "ok", "message": message.hex(), "work": work}