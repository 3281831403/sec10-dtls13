"""Public smoke tests for the DTLS 1.3 record layer."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from dtls13 import (
    EPOCH_MAX,
    HEADER_LEN,
    KEY_LEN,
    MAGIC,
    NONCE_LEN,
    STAGES,
    TAG_LEN,
    WINDOW,
    ack_ranges,
    epoch_key,
    hkdf_expand_label,
    new_state,
    open_record,
    parameters,
    protect,
    unprotect,
)

SECRET = bytes(range(32))
RECORD = bytes.fromhex("4454313300000000010005d63925fed6799981a87a2496a05f7a663372b41a07")


def spec_expand(secret, label, context, length):
    body = length.to_bytes(2, "big") + bytes([6 + len(label)]) + b"dtls13 " + label + bytes([len(context)]) + context
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(secret), block + body + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def test_key_schedule() -> None:
    assert parameters()["key_len"] == KEY_LEN == 16
    assert parameters()["nonce_len"] == NONCE_LEN == 12
    material = epoch_key(SECRET, 0)
    assert material["key"] == spec_expand(SECRET, b"key", b"\x00", KEY_LEN)
    assert material["nonce"] == spec_expand(SECRET, b"iv", b"\x00", NONCE_LEN)
    assert material["key"].hex() == "9eb523f6dfeebd071a7324b8408f06cd"
    assert material["nonce"].hex() == "6b42ad6ae8fd40399c72fbf9"
    other = epoch_key(SECRET, 1)
    assert other["key"] != material["key"] and other["nonce"] != material["nonce"]
    for bad in (4, -1, 255):
        with pytest.raises(ValueError):
            epoch_key(SECRET, bad)
    with pytest.raises(ValueError):
        epoch_key(SECRET[:16], 0)


def test_record_layout_and_pinned_bytes() -> None:
    assert parameters()["header_len"] == HEADER_LEN == 11
    assert parameters()["tag_len"] == TAG_LEN == 16
    assert parameters()["magic"] == MAGIC
    record = protect(SECRET, 0, 1, b"hello", b"aad")
    assert record == RECORD
    assert len(record) == HEADER_LEN + 5 + TAG_LEN
    assert record[:4] == MAGIC and record[4] == 0
    assert int.from_bytes(record[5:9], "big") == 1
    assert int.from_bytes(record[9:11], "big") == 5
    assert unprotect(SECRET, 0, record, b"aad") == b"hello"
    assert unprotect(SECRET, 0, protect(SECRET, 0, 9, b""), b"") == b""
    with pytest.raises(ValueError):
        unprotect(SECRET, 0, record, b"other")


def test_tag_and_associated_data() -> None:
    record = protect(SECRET, 0, 3, b"payload", b"header-aad")
    for position in (-1, -8, -16):
        broken = bytearray(record)
        broken[position] ^= 0x01
        with pytest.raises(ValueError):
            unprotect(SECRET, 0, bytes(broken), b"header-aad")
    with pytest.raises(ValueError):
        unprotect(SECRET, 0, record, b"different")
    with pytest.raises(ValueError):
        unprotect(SECRET, 1, record, b"header-aad")
    good = open_record(new_state(), SECRET, record, b"header-aad")
    assert good["state"] == "accepted" and good["plaintext"] == b"payload"
    assert len(good["digest"]) == 32


def test_epoch_replay_and_window() -> None:
    assert EPOCH_MAX == 3 and WINDOW == 32
    state = new_state()
    for sequence in (1, 2, 5):
        assert open_record(state, SECRET, protect(SECRET, 0, sequence, b"x"), b"")["state"] == "accepted"
    replay = open_record(state, SECRET, protect(SECRET, 0, 5, b"y"), b"")
    assert (replay["stage"], replay["reason"]) == ("replay", "replay")
    assert replay["stages"] == STAGES[:3]
    bad_epoch = open_record(new_state(), SECRET, protect(SECRET, 0, 1, b"x"), b"")
    assert bad_epoch["state"] == "accepted"
    forged = bytearray(protect(SECRET, 0, 1, b"x"))
    forged[4] = 4
    refused = open_record(new_state(), SECRET, bytes(forged), b"")
    assert (refused["stage"], refused["reason"]) == ("epoch", "bad_epoch")

    assert open_record(state, SECRET, protect(SECRET, 0, 40, b"new"), b"")["state"] == "accepted"
    stale = open_record(state, SECRET, protect(SECRET, 0, 3, b"old"), b"")
    assert (stale["stage"], stale["reason"]) == ("replay", "too_old")
    boundary = open_record(state, SECRET, protect(SECRET, 0, 40 - WINDOW, b"edge"), b"")
    assert (boundary["stage"], boundary["reason"]) == ("replay", "too_old")
    assert open_record(state, SECRET, protect(SECRET, 0, 40 - WINDOW + 1, b"edge"), b"")["state"] == "accepted" 


def test_ack_ranges_and_rollback() -> None:
    assert ack_ranges([1, 2, 3, 7, 9, 10, 11]) == bytes.fromhex(
        "0300000001000000030000000700000007000000090000000b"
    )
    assert ack_ranges([4, 5, 6, 9]) == bytes.fromhex("0200000004000000060000000900000009")
    assert ack_ranges([8]) == bytes.fromhex("010000000800000008")
    with pytest.raises(ValueError):
        ack_ranges([])

    state = new_state()
    assert open_record(state, SECRET, protect(SECRET, 0, 4, b"ok"), b"")["state"] == "accepted"
    snapshot = {"highest": state["highest"], "seen": list(state["seen"]), "count": state["count"]}
    broken = bytearray(protect(SECRET, 0, 6, b"no"))
    broken[-1] ^= 0x01
    refused = open_record(state, SECRET, bytes(broken), b"")
    assert (refused["stage"], refused["reason"]) == ("aead", "bad_tag")
    assert state["highest"] == snapshot["highest"] and state["seen"] == snapshot["seen"]
    assert state["count"] == snapshot["count"]
    assert open_record(state, SECRET, protect(SECRET, 0, 7, b"yes"), b"")["state"] == "accepted"