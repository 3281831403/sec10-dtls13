"""DTLS 1.3 style record protection with a toy AEAD.

A record is a fixed header -- magic, epoch, sequence number and plaintext
length -- followed by a keystream encrypted body and a sixteen byte tag.  The
record key is derived from the epoch secret with labelled expansion, the
nonce folds the sequence number into the base nonce, and the tag covers the
associated data, the header and the plaintext.

A record walks five ordered stages -- parse, epoch, replay, aead, verdict --
and the replay book is written only when the tag holds.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid dtls record"

MAGIC = b"DT13"
EPOCH_MAX = 3
KEY_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
HEADER_LEN = 11
WINDOW = 32
STAGES = ["parse", "epoch", "replay", "aead", "verdict"]


def parameters():
    """Wire sizes, epoch window and stage names."""
    return {
        "magic": MAGIC,
        "epoch_max": EPOCH_MAX,
        "key_len": KEY_LEN,
        "nonce_len": NONCE_LEN,
        "tag_len": TAG_LEN,
        "header_len": HEADER_LEN,
        "window": WINDOW,
        "stages": list(STAGES),
    }


def _hkdf_expand(prk, info, length):
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(prk), block + bytes(info) + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf_expand_label(secret, label, context, length):
    """Labelled expansion with a two byte length and a context byte."""
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError(ERROR)
    body = (
        length.to_bytes(2, "big")
        + bytes([6 + len(bytes(label))])
        + b"dtls13 "
        + bytes(label)
        + bytes([len(bytes(context))])
        + bytes(context)
    )
    return _hkdf_expand(secret, body, length)


def epoch_key(secret, epoch):
    """Key and base nonce for one epoch."""
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 0 <= epoch <= EPOCH_MAX:
        raise ValueError(ERROR)
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != 32:
        raise ValueError(ERROR)
    context = bytes([epoch])
    return {
        "key": hkdf_expand_label(secret, b"key", context, KEY_LEN),
        "nonce": hkdf_expand_label(secret, b"iv", context, NONCE_LEN),
    }


def _nonce(base, sequence):
    """Fold the sequence number into the last four nonce bytes."""
    pad = bytearray(base)
    tail = int(sequence).to_bytes(4, "big")
    for index in range(4):
        pad[NONCE_LEN - 4 + index] ^= tail[index]
    return bytes(pad)


def _keystream(key, nonce, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(bytes(key), bytes(nonce) + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def _tag(key, aad, header, plaintext):
    return hmac.new(bytes(key), bytes(aad) + bytes(header) + bytes(plaintext), hashlib.sha256).digest()[:TAG_LEN]


def protect(secret, epoch, sequence, plaintext, aad=b""):
    """Header, encrypted body and tag for one record."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError(ERROR)
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 0 <= sequence <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    material = epoch_key(secret, epoch)
    header = (
        MAGIC
        + bytes([epoch])
        + int(sequence).to_bytes(4, "big")
        + len(plaintext).to_bytes(2, "big")
    )
    nonce = _nonce(material["nonce"], sequence)
    stream = _keystream(material["key"], nonce, len(plaintext))
    body = bytes(a ^ b for a, b in zip(bytes(plaintext), stream))
    return header + body + _tag(material["key"], bytes(aad), header, bytes(plaintext))


def unprotect(secret, epoch, blob, aad=b""):
    """Recover the plaintext or raise."""
    header, body, tag, plaintext_length = _split(blob)
    material = epoch_key(secret, epoch)
    nonce = _nonce(material["nonce"], int.from_bytes(header[5:9], "big"))
    stream = _keystream(material["key"], nonce, plaintext_length)
    plaintext = bytes(a ^ b for a, b in zip(body, stream))
    expected = _tag(material["key"], bytes(aad), header, plaintext)
    if not hmac.compare_digest(tag, expected):
        raise ValueError(ERROR)
    return plaintext


def _split(blob):
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError(ERROR)
    raw = bytes(blob)
    if len(raw) < HEADER_LEN + TAG_LEN or raw[:4] != MAGIC:
        raise ValueError(ERROR)
    epoch = raw[4]
    sequence = int.from_bytes(raw[5:9], "big")
    length = int.from_bytes(raw[9:11], "big")
    if len(raw) != HEADER_LEN + length + TAG_LEN:
        raise ValueError(ERROR)
    header = raw[:HEADER_LEN]
    body = raw[HEADER_LEN : HEADER_LEN + length]
    tag = raw[HEADER_LEN + length :]
    return header, body, tag, length


def ack_ranges(sequences):
    """Merge sorted sequence numbers into inclusive ranges."""
    if not isinstance(sequences, (list, tuple)) or not sequences:
        raise ValueError(ERROR)
    ordered = sorted(set(sequences))
    ranges = []
    start = ordered[0]
    previous = ordered[0]
    for value in ordered[1:]:
        if value == previous + 1:
            previous = value
            continue
        ranges.append((start, previous))
        start = value
        previous = value
    ranges.append((start, previous))
    out = bytes([len(ranges)])
    for start, end in ranges:
        out += int(start).to_bytes(4, "big") + int(end).to_bytes(4, "big")
    return out


def new_state():
    """Replay book: highest sequence seen, the window and a counter."""
    return {"highest": -1, "seen": [], "count": 0}


def open_record(state, secret, blob, aad=b""):
    """Five ordered stages; the replay book moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "bad_record",
        "stages": ["parse"],
        "epoch": None,
        "sequence": None,
        "plaintext": None,
        "digest": None,
    }
    if not isinstance(state, dict) or not isinstance(state.get("seen"), list):
        raise ValueError(ERROR)
    try:
        header, body, tag, length = _split(blob)
    except ValueError:
        return result
    epoch = header[4]
    sequence = int.from_bytes(header[5:9], "big")

    result["stage"] = "epoch"
    if epoch > EPOCH_MAX:
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_epoch"
        return result

    result["stage"] = "replay"
    if sequence <= state["highest"] - WINDOW:
        result["stages"] = STAGES[:3]
        result["reason"] = "too_old"
        return result
    if sequence in state["seen"]:
        result["stages"] = STAGES[:3]
        result["reason"] = "replay"
        return result

    result["stage"] = "aead"
    try:
        plaintext = unprotect(secret, epoch, blob, aad)
    except ValueError:
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_tag"
        return result

    state["highest"] = max(state["highest"], sequence)
    state["seen"].append(sequence)
    state["count"] = state.get("count", 0) + 1
    result["state"] = "accepted"
    result["stage"] = "verdict"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["epoch"] = epoch
    result["sequence"] = sequence
    result["plaintext"] = plaintext
    result["digest"] = hashlib.sha256(tag + header + plaintext).digest()
    return result