"""Public smoke tests for the UWB ranging gate."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from uwbmac import (
    ALLOWED_IES,
    MAX_IES,
    STAGES,
    check_slot,
    derive_ranging_key,
    evaluate_policy,
    normalize_eui,
    parse_frame_control,
    parse_ie_chain,
    profile,
    run_mac_gate,
)

ROUND = {"index": 7, "slots": 8, "slot_span_us": 2400, "round_us": 19200}
POLICY = {"allowed_ies": list(ALLOWED_IES), "required_ies": ["1a", "0f"]}
PEER = "aabbccddeeff0011"
KEY = "00112233445566778899aabbccddeeff"


def _doc(**over):
    base = {
        "round": dict(ROUND),
        "slot": 3,
        "fcf": "ee09",
        "dest": PEER,
        "ies": "1a:2b00;0f:",
        "key": KEY,
        "policy": dict(POLICY),
    }
    base.update(over)
    return base


def test_profile_address_and_frame_control():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["versions"] == [0, 1, 2]
    assert front["max_ies"] == MAX_IES
    assert front["allowed_ies"] == list(ALLOWED_IES)
    assert normalize_eui("AA:BB:CC:DD:EE:FF:00:11") == PEER
    assert normalize_eui("aa-bb-cc-dd-ee-ff-00-11") == PEER
    assert normalize_eui(" aa bb cc dd ee ff 00 11 ") == PEER
    with pytest.raises(ValueError):
        normalize_eui("ffffffffffffffff")
    with pytest.raises(ValueError):
        normalize_eui("0000000000000000")
    with pytest.raises(ValueError):
        normalize_eui("01:bb:cc:dd:ee:ff:00:11")
    with pytest.raises(ValueError):
        normalize_eui("aabbccddeeff001")
    frame = parse_frame_control("0xEE09")
    assert frame["version"] == 2
    assert frame["frame_type"] == 1
    assert frame["security"] is True
    assert frame["ie_present"] is True
    assert frame["dest_mode"] == 3
    assert frame["src_mode"] == 3
    assert parse_frame_control(60937) == frame
    short = parse_frame_control("8801")
    assert short["version"] == 0
    assert short["dest_mode"] == 2
    assert short["src_mode"] == 2
    assert short["ie_present"] is False
    with pytest.raises(ValueError):
        parse_frame_control("ee0")
    with pytest.raises(ValueError):
        parse_frame_control("zz09")


def test_information_element_chain_shape():
    chain = parse_ie_chain("1a:2b00;2e:00112233aabb;0f:")
    assert [item["id"] for item in chain] == ["1a", "2e", "0f"]
    assert chain[1]["payload"] == "00112233aabb"
    ordered = parse_ie_chain("2e:00112233aabb;1a:2b00;0f:")
    assert [item["id"] for item in ordered] == ["2e", "1a", "0f"]
    with pytest.raises(ValueError):
        parse_ie_chain("1a:2b00;1a:2b01;0f:")
    with pytest.raises(ValueError):
        parse_ie_chain("0f:;1a:2b00")
    with pytest.raises(ValueError):
        parse_ie_chain("2e:0011;0f:")
    with pytest.raises(ValueError):
        parse_ie_chain("1a:2b0;0f:")
    with pytest.raises(ValueError):
        parse_ie_chain("1a:2b00")
    with pytest.raises(ValueError):
        parse_ie_chain("1a:2b00;0f:;")


def test_slot_window_bounds():
    window = check_slot(ROUND, 3)
    assert window["index"] == 7
    assert window["slot"] == 3
    assert window["start_us"] == 7200
    assert window["end_us"] == 9600
    assert check_slot(ROUND, 0)["start_us"] == 0
    assert check_slot(ROUND, 7)["end_us"] == 19200
    with pytest.raises(ValueError):
        check_slot(ROUND, 8)
    with pytest.raises(ValueError):
        check_slot(ROUND, -1)
    with pytest.raises(ValueError):
        check_slot(dict(ROUND, slot_span_us=3000), 7)
    with pytest.raises(ValueError):
        check_slot({"index": 7, "slots": 8, "slot_span_us": 2400}, 1)


def test_key_derivation_width_and_layout():
    expected = hmac.new(
        bytes.fromhex(KEY),
        bytes.fromhex(PEER) + (7).to_bytes(4, "big"),
        hashlib.sha256,
    ).hexdigest()
    assert derive_ranging_key(KEY, PEER, 7) == expected
    assert derive_ranging_key(KEY.upper(), "AA-BB-CC-DD-EE-FF-00-11", 7) == expected
    with pytest.raises(ValueError):
        derive_ranging_key("0011223344556677", PEER, 7)
    with pytest.raises(ValueError):
        derive_ranging_key(KEY + "0", PEER, 7)
    with pytest.raises(ValueError):
        derive_ranging_key(KEY, PEER, 2 ** 32)
    with pytest.raises(ValueError):
        derive_ranging_key(KEY, PEER, -1)


def test_gate_walk_and_refusal_rollback():
    accepted = run_mac_gate(_doc())
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["slot"] == 3
    assert accepted["digest"] == derive_ranging_key(KEY, PEER, 7)
    assert accepted["classes"] == ("ranging", "termination")
    late = run_mac_gate(_doc(slot=8))
    assert late["state"] == "rejected"
    assert late["stage"] == "schedule"
    assert late["stages"] == ["decode", "ies", "schedule"]
    assert late["slot"] == -1
    assert late["digest"] == ""
    assert late["classes"] == ()
    unsecured = run_mac_gate(_doc(fcf="ee01"))
    assert unsecured["stage"] == "policy"
    assert unsecured["stages"] == list(STAGES[:5])
    assert run_mac_gate(_doc()) == accepted
    assert evaluate_policy(parse_frame_control("ee09"), parse_ie_chain("1a:2b00;0f:"), POLICY)[
        "state"
    ] == "ok"