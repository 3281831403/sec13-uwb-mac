"""UWB MAC gate for one ranging round.

A ranging round names its index, its slot count, the slot span and the round
duration.  A frame control word is read as two hexadecimal bytes, an extended
address is folded to a lower case EUI without separators, and the information
element chain is read as element identifier and payload pairs.  Ranging keys are
derived from the key material, the peer address and the round index.  The gate
walks decode, ies, schedule, crypto, policy and emit; a refusal stops at its own
stage, keeps the stages already walked and clears the slot and digest it would
otherwise publish.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid ranging frame"
STAGES = ("decode", "ies", "schedule", "crypto", "policy", "emit")
FRAME_TYPES = (0, 1, 3, 5)
VERSIONS = (0, 1, 2)
TERMINATION = ("00", "0f")
VENDOR_IE = "2e"
ALLOWED_IES = ("00", "0f", "1a", "2e", "3d")
CLASSES = {
    "00": "termination",
    "0f": "termination",
    "1a": "ranging",
    "2e": "vendor",
    "3d": "schedule",
}
MAX_PAYLOAD = 256
MAX_IES = 6
HEX_PATTERN = re.compile(r"[0-9a-f]+")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def profile():
    """Report the frame vocabulary and the slot budget in force."""
    return {
        "stages": list(STAGES),
        "frame_types": list(FRAME_TYPES),
        "versions": list(VERSIONS),
        "allowed_ies": list(ALLOWED_IES),
        "termination": list(TERMINATION),
        "max_payload": MAX_PAYLOAD,
        "max_ies": MAX_IES,
        "eui_hex_digits": 16,
    }


def normalize_eui(value):
    """Fold one extended address into lower case hexadecimal."""
    text = _text(value, 32)
    for separator in (":", "-", " "):
        text = text.replace(separator, "")
    text = text.lower()
    if len(text) != 16 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    if text in ("0000000000000000", "ffffffffffffffff"):
        raise ValueError(ERROR)
    if int(text[:2], 16) & 0x1:
        raise ValueError(ERROR)
    return text


def parse_frame_control(value):
    """Decode one frame control word into its named fields."""
    if isinstance(value, int) and not isinstance(value, bool):
        number = value
    else:
        text = _text(value, 6).lower()
        if text.startswith("0x"):
            text = text[2:]
        if len(text) != 4 or not HEX_PATTERN.fullmatch(text):
            raise ValueError(ERROR)
        number = int(text, 16)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(ERROR)
    frame_type = number & 0x7
    if frame_type not in FRAME_TYPES:
        raise ValueError(ERROR)
    version = (number >> 12) & 0x3
    if version not in VERSIONS:
        raise ValueError(ERROR)
    return {
        "frame_type": frame_type,
        "security": bool(number & 0x8),
        "frame_pending": bool(number & 0x10),
        "ack_request": bool(number & 0x20),
        "pan_compression": bool(number & 0x40),
        "ie_present": bool(number & 0x200),
        "dest_mode": (number >> 10) & 0x3,
        "src_mode": (number >> 14) & 0x3,
        "version": version,
    }


def parse_ie_chain(value):
    """Read one information element chain in written order."""
    body = _text(value, 400)
    parts = body.split(";")
    if not 1 <= len(parts) <= MAX_IES:
        raise ValueError(ERROR)
    entries = []
    seen = set()
    terminated = False
    last = len(parts) - 1
    for position, chunk in enumerate(parts):
        ident, separator, payload = chunk.partition(":")
        if not separator or len(ident) != 2:
            raise ValueError(ERROR)
        ident = ident.lower()
        payload = payload.lower()
        if not HEX_PATTERN.fullmatch(ident):
            raise ValueError(ERROR)
        if payload and not HEX_PATTERN.fullmatch(payload):
            raise ValueError(ERROR)
        if len(payload) % 2 or len(payload) // 2 > MAX_PAYLOAD:
            raise ValueError(ERROR)
        if ident in seen:
            raise ValueError(ERROR)
        seen.add(ident)
        if ident in TERMINATION:
            if payload or terminated or position != last:
                raise ValueError(ERROR)
            terminated = True
        elif ident == VENDOR_IE:
            if len(payload) // 2 < 4:
                raise ValueError(ERROR)
        entries.append({"id": ident, "payload": payload})
    if not terminated:
        raise ValueError(ERROR)
    return tuple(entries)


def check_slot(round_info, slot):
    """Place one slot inside its ranging round."""
    if not isinstance(round_info, dict):
        raise ValueError(ERROR)
    if set(round_info) != {"index", "slots", "slot_span_us", "round_us"}:
        raise ValueError(ERROR)
    values = {}
    for name in ("index", "slots", "slot_span_us", "round_us"):
        raw = round_info[name]
        if not isinstance(raw, int) or isinstance(raw, bool) or raw < 1:
            raise ValueError(ERROR)
        values[name] = raw
    if values["slots"] * values["slot_span_us"] > values["round_us"]:
        raise ValueError(ERROR)
    if not isinstance(slot, int) or isinstance(slot, bool) or slot < 0:
        raise ValueError(ERROR)
    if slot >= values["slots"]:
        raise ValueError(ERROR)
    end = (slot + 1) * values["slot_span_us"]
    return {
        "index": values["index"],
        "slot": slot,
        "start_us": slot * values["slot_span_us"],
        "end_us": end,
    }


def derive_ranging_key(material, peer, index):
    """Derive the ranging key bound to one peer and one round."""
    key = _text(material, 64).lower()
    if len(key) < 32 or len(key) % 2 or len(key) > 64 or not HEX_PATTERN.fullmatch(key):
        raise ValueError(ERROR)
    address = normalize_eui(peer)
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError(ERROR)
    if not 0 <= index <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    message = bytes.fromhex(address) + index.to_bytes(4, "big")
    return hmac.new(bytes.fromhex(key), message, hashlib.sha256).hexdigest()


def evaluate_policy(frame, ies, policy):
    """Bind frame shape and element set to the ranging policy."""
    result = {"state": "rejected", "reason": "", "classes": ()}
    if not isinstance(frame, dict) or not isinstance(policy, dict):
        raise ValueError(ERROR)
    if frame.get("version") != 2:
        result["reason"] = "frame_version"
        return result
    if not frame.get("security"):
        result["reason"] = "security_disabled"
        return result
    if not frame.get("ie_present"):
        result["reason"] = "ie_absent"
        return result
    if frame.get("dest_mode") != 3 or frame.get("src_mode") != 3:
        result["reason"] = "addressing_mode"
        return result
    allowed = policy.get("allowed_ies")
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError(ERROR)
    if any(item["id"] not in allowed for item in ies):
        result["reason"] = "ie_not_permitted"
        return result
    required = policy.get("required_ies") or ()
    present = {item["id"] for item in ies}
    for ident in required:
        if ident not in present:
            result["reason"] = "ie_missing"
            return result
    classes = sorted(CLASSES.get(item["id"], "other") for item in ies)
    result.update(state="ok", classes=tuple(classes))
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["slot"] = -1
    result["digest"] = ""
    result["classes"] = ()
    return result


def run_mac_gate(document):
    """Walk decode, ies, schedule, crypto, policy and emit for one frame."""
    result = {
        "state": "rejected",
        "stage": "decode",
        "reason": "",
        "stages": [],
        "slot": -1,
        "digest": "",
        "classes": (),
    }
    if not isinstance(document, dict) or set(document) != {
        "round",
        "slot",
        "fcf",
        "dest",
        "ies",
        "key",
        "policy",
    }:
        return _reject(result, "decode", "malformed_document")
    try:
        frame = parse_frame_control(document["fcf"])
        peer = normalize_eui(document["dest"])
    except (TypeError, ValueError):
        return _reject(result, "decode", "malformed_frame")
    try:
        ies = parse_ie_chain(document["ies"])
    except (TypeError, ValueError):
        return _reject(result, "ies", "malformed_ies")
    try:
        window = check_slot(document["round"], document["slot"])
    except (TypeError, ValueError):
        return _reject(result, "schedule", "slot_out_of_round")
    try:
        digest = derive_ranging_key(document["key"], peer, window["index"])
    except (TypeError, ValueError):
        return _reject(result, "crypto", "bad_key_material")
    result["digest"] = digest
    verdict = evaluate_policy(frame, ies, document["policy"])
    if verdict["state"] != "ok":
        return _reject(result, "policy", verdict["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        slot=window["slot"],
        digest=digest,
        classes=verdict["classes"],
    )
    return result
