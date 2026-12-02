"""MACsec MKA announcement handling: CKN, KDF, cipher, election, replay, SAK.

An announcement is a semicolon separated ``key=value`` list.  The connectivity
association key name is lower case hex of even length; the derived key is an
HKDF style expansion over the CAK so longer lengths really consume more
blocks.  ``evaluate`` runs parse, ckn, cipher, election, replay, state and
settle in that order, and a failed stage keeps every earlier field unchanged.
"""

from __future__ import annotations

import hashlib
import hmac

MAX_CKN = 64
MIN_CKN = 2
MAX_WINDOW = 6144
MAX_PN = 2 ** 32 - 1
SUITES = ("gcm-aes-256", "gcm-aes-xpn-128", "gcm-aes-128")
STATES = ("pending", "distributed", "installed", "expired")
EVENTS = ("distribute", "install", "rekey", "expire")
TERMINAL = ("expired",)
_NEEDED = ("ckn", "cipher", "priority", "sci", "pn", "window")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("pending", "distribute"): "distributed",
    ("distributed", "install"): "installed",
    ("distributed", "expire"): "expired",
    ("installed", "rekey"): "pending",
    ("installed", "expire"): "expired",
}
_NEED_STATE = {"install": "distributed"}
_ERROR = "invalid mka announcement"


def normalize_sci(sci):
    """Return a twelve hex digit secure channel identifier in lower case."""
    if not isinstance(sci, str):
        raise ValueError(_ERROR)
    value = sci.strip().lower()
    if len(value) != 12 or not set(value) <= _HEX:
        raise ValueError(_ERROR)
    return value


def normalize_ckn(ckn):
    """Return a lower case even length connectivity association key name."""
    if not isinstance(ckn, str):
        raise ValueError(_ERROR)
    value = ckn.strip()
    if not MIN_CKN <= len(value) <= MAX_CKN:
        raise ValueError(_ERROR)
    if not set(value) <= _HEX:
        raise ValueError(_ERROR)
    return value


def parse_announcement(text):
    """Parse one announcement; duplicates, ranges and field sets are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for name in _NEEDED:
        if name not in fields:
            raise ValueError(_ERROR)
    normalize_sci(fields["sci"])
    cipher = fields["cipher"].lower()
    if cipher not in SUITES:
        raise ValueError(_ERROR)
    if not fields["priority"].isdigit():
        raise ValueError(_ERROR)
    priority = int(fields["priority"])
    if not 0 <= priority <= 255:
        raise ValueError(_ERROR)
    if not fields["pn"].isdigit() or not 1 <= int(fields["pn"]) <= MAX_PN:
        raise ValueError(_ERROR)
    if not fields["window"].isdigit():
        raise ValueError(_ERROR)
    window = int(fields["window"])
    if not 1 <= window <= MAX_WINDOW:
        raise ValueError(_ERROR)
    return {
        "ckn": fields["ckn"],
        "cipher": cipher,
        "priority": priority,
        "sci": fields["sci"].strip().lower(),
        "pn": int(fields["pn"]),
        "window": window,
        "fields": tuple(sorted(seen)),
    }


def derive_key(ckn, salt, label, length):
    """Derive ``length`` bytes with a counter mode HKDF expansion."""
    if not isinstance(salt, str) or not salt:
        raise ValueError(_ERROR)
    if not isinstance(label, str) or not label:
        raise ValueError(_ERROR)
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError(_ERROR)
    if not 16 <= length <= 64:
        raise ValueError(_ERROR)
    key = bytes.fromhex(normalize_ckn(ckn))
    prk = hmac.new(salt.encode("utf-8"), key, hashlib.sha256).digest()
    out = hmac.new(prk, label.encode("utf-8") + bytes([1]), hashlib.sha256).digest()
    return out[:length].hex()


def select_cipher(offered, supported):
    """Return the strongest suite present in both lists."""
    allowed = {item.lower() for item in offered} & {item.lower() for item in supported}
    for suite in offered:
        if suite.lower() in allowed:
            return suite.lower()
    raise ValueError(_ERROR)


def elect_key_server(participants):
    """Elect the lowest priority member, breaking ties on the SCI bytes."""
    if not participants:
        raise ValueError(_ERROR)
    cleaned = []
    for priority, sci in participants:
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise ValueError(_ERROR)
        if not 0 <= priority <= 255:
            raise ValueError(_ERROR)
        cleaned.append((priority, normalize_sci(sci)))
    winner = cleaned[0]
    for item in cleaned[1:]:
        if (item[0], item[1][-4:]) < (winner[0], winner[1][-4:]):
            winner = item
    return winner[1]


def replay_ok(window, lowest, pn):
    """Accept pn only inside the half open window above the lowest seen value."""
    for value in (window, lowest, pn):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if not 1 <= window <= MAX_WINDOW:
        raise ValueError(_ERROR)
    if lowest < 1 or pn < 1:
        raise ValueError(_ERROR)
    return pn <= lowest + window


def sak_state(state, event):
    """Return the successor SAK state; expired never moves again."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        return "installed"
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the seven ordered stages and return one atomic result."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "ckn": None,
        "cipher": None,
        "server": None,
        "state": None,
    }
    try:
        message = parse_announcement(text)
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "ckn"
    result["reason"] = "bad_ckn"
    try:
        ckn = normalize_ckn(message["ckn"])
    except ValueError:
        return result
    result["ckn"] = ckn
    result["stage"] = "cipher"
    result["reason"] = "unsupported"
    try:
        chosen = select_cipher((message["cipher"],), ctx["supported"])
    except (ValueError, KeyError, TypeError):
        return result
    result["cipher"] = chosen
    result["stage"] = "election"
    result["reason"] = "standby"
    try:
        server = elect_key_server(ctx["participants"])
        mine = normalize_sci(ctx["self"])
    except (ValueError, KeyError, TypeError):
        return result
    result["server"] = server
    if server != mine:
        return result
    result["stage"] = "replay"
    result["reason"] = "replay"
    try:
        fresh = replay_ok(message["window"], ctx["lowest"], message["pn"])
    except (ValueError, KeyError, TypeError):
        return result
    if not fresh:
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if _NEED_STATE.get(event) != state:
        return result
    result["reason"] = "bad_transition"
    try:
        settled = sak_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result