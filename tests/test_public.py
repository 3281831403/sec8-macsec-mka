"""Public smoke tests for MACsec MKA announcement handling."""

from __future__ import annotations

import pytest

from mka import (
    derive_key,
    elect_key_server,
    evaluate,
    normalize_ckn,
    parse_announcement,
    replay_ok,
    sak_state,
    select_cipher,
)

CTX = {
    "supported": ("gcm-aes-128", "gcm-aes-256"),
    "participants": [(100, "aabbccddeeff")],
    "self": "aabbccddeeff",
    "lowest": 10,
    "state": "distributed",
    "event": "install",
}


def announce(ckn="0011223344556677", cipher="gcm-aes-128", priority=100,
             sci="aabbccddeeff", pn=10, window=64):
    return "; ".join([
        "ckn=" + ckn,
        "cipher=" + cipher,
        "priority=" + str(priority),
        "sci=" + sci,
        "pn=" + str(pn),
        "window=" + str(window),
    ])


def test_announcement_fields_and_ranges() -> None:
    message = parse_announcement(announce())
    assert message["priority"] == 100
    assert message["pn"] == 10
    assert message["window"] == 64
    with pytest.raises(ValueError):
        parse_announcement(announce() + "; pn=11")
    with pytest.raises(ValueError):
        parse_announcement(announce(window=5000))
    with pytest.raises(ValueError):
        parse_announcement(announce(cipher="gcm-aes-192"))
    with pytest.raises(ValueError):
        parse_announcement(announce(priority=256))
    with pytest.raises(ValueError):
        parse_announcement(announce(sci="aabbccddee"))


def test_ckn_is_lower_case_and_even() -> None:
    assert normalize_ckn("AABBCCDD") == "aabbccdd"
    assert normalize_ckn(" a1b2 ") == "a1b2"
    for bad in ("abc", "a", "zz1122", "aa" * 33):
        with pytest.raises(ValueError):
            normalize_ckn(bad)


def test_derived_key_expands_by_length() -> None:
    short = derive_key("00112233", "salt", "sak", 16)
    long = derive_key("00112233", "salt", "sak", 48)
    assert len(short) == 32
    assert len(long) == 96
    assert long.startswith(short)
    assert derive_key("00112233", "salt", "sak", 48) == long
    assert derive_key("00112233", "salt", "other", 48) != long
    assert derive_key("00112233", "pepper", "sak", 48) != long
    with pytest.raises(ValueError):
        derive_key("00112233", "salt", "sak", 12)
    with pytest.raises(ValueError):
        derive_key("00112233", "", "sak", 16)


def test_cipher_strength_election_and_replay() -> None:
    assert select_cipher(("gcm-aes-128", "gcm-aes-256"), ("gcm-aes-256", "gcm-aes-128")) == "gcm-aes-256"
    assert select_cipher(("gcm-aes-128",), ("gcm-aes-128",)) == "gcm-aes-128"
    with pytest.raises(ValueError):
        select_cipher(("gcm-aes-128",), ("gcm-aes-256",))
    assert elect_key_server([(100, "aa0000000002"), (100, "bb0000000001")]) == "aa0000000002"
    assert elect_key_server([(20, "aabbccddeeff"), (10, "bbccddeeff00")]) == "bbccddeeff00"
    with pytest.raises(ValueError):
        elect_key_server([])
    assert replay_ok(64, 100, 163) is True
    assert replay_ok(64, 100, 164) is False
    assert replay_ok(64, 100, 99) is False


def test_sak_machine_and_full_pipeline() -> None:
    assert sak_state("pending", "distribute") == "distributed"
    assert sak_state("distributed", "install") == "installed"
    assert sak_state("installed", "rekey") == "distributed"
    assert sak_state("installed", "expire") == "expired"
    with pytest.raises(ValueError):
        sak_state("expired", "rekey")
    with pytest.raises(ValueError):
        sak_state("pending", "install")
    assert evaluate(announce(), CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "ckn": "0011223344556677",
        "cipher": "gcm-aes-128",
        "server": "aabbccddeeff",
        "state": "installed",
    }
    standby = evaluate(announce(), dict(CTX, self="bbccddeeff00"))
    assert (standby["stage"], standby["reason"], standby["state"]) == ("election", "standby", "distributed")
    stale = evaluate(announce(pn=9), CTX)
    assert (stale["stage"], stale["reason"], stale["state"]) == ("replay", "replay", "distributed")