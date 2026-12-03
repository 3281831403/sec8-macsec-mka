"""MACsec MKA announcement handling: CKN, KDF, cipher, election, replay, SAK.

An announcement is a semicolon separated ``key=value`` list.  The connectivity
association key name is lower case hex of even length; the derived key is an
RFC 5869 style HKDF expansion over the CAK so longer lengths really consume
more counter blocks.  ``evaluate`` runs parse, ckn, cipher, election, replay,
state and settle in that order, and a failed stage keeps every earlier field
unchanged.
"""

from __future__ import annotations

import hashlib
import hmac

MAX_CKN = 64
MIN_CKN = 2
MAX_WINDOW = 4096
MAX_PN = 2 ** 32 - 1
# Canonical strength order, strongest first; offer order must never matter.
SUITES = ("gcm-aes-256", "gcm-aes-xpn-128", "gcm-aes-128")
STATES = ("pending", "distributed", "installed", "expired")
EVENTS = ("distribute", "install", "rekey", "expire")
TERMINAL = ("expired",)
_NEEDED = ("ckn", "cipher", "priority", "sci", "pn", "window")
_HEX = set("0123456789abcdef")
# Exactly the four transitions named in the specification.  Every other
# state/event pair is rejected, and nothing ever leaves the terminal state.
_TRANSITIONS = {
    ("pending", "distribute"): "distributed",
    ("distributed", "install"): "installed",
    ("installed", "rekey"): "distributed",
    ("installed", "expire"): "expired",
}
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
    """Return a lower case even length connectivity association key name.

    The name is trimmed and folded to lower case; it must carry 2..64 hex
    characters and the count must be even, so an odd length is rejected at
    once.
    """
    if not isinstance(ckn, str):
        raise ValueError(_ERROR)
    value = ckn.strip().lower()
    if not MIN_CKN <= len(value) <= MAX_CKN or len(value) % 2 != 0:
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
    sci = normalize_sci(fields["sci"])
    cipher = fields["cipher"].strip().lower()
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
        # Content validation (hex/even length) is deferred to the ckn stage of
        # evaluate(); parsing only trims and folds case.
        "ckn": fields["ckn"].strip().lower(),
        "cipher": cipher,
        "priority": priority,
        "sci": sci,
        "pn": int(fields["pn"]),
        "window": window,
        "fields": tuple(sorted(seen)),
    }


def derive_key(ckn, salt, label, length):
    """Derive ``length`` bytes with RFC 5869 HKDF extract-and-expand.

    The CKN hex string is the input keying material, ``salt`` the HKDF salt
    and ``label`` the info.  SHA-256 yields 32 byte counter blocks
    ``T(i) = HMAC(PRK, T(i-1) || label || i)``, so every full 32 bytes
    consumes one counter block: requesting 48 bytes expands two blocks and the
    hex result always has ``2 * length`` characters (96 for 48 bytes).  The
    expansion is deterministic for fixed inputs and changes whenever the salt
    or the label changes.
    """
    if not isinstance(salt, str) or not salt:
        raise ValueError(_ERROR)
    if not isinstance(label, str) or not label:
        raise ValueError(_ERROR)
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError(_ERROR)
    if not 16 <= length <= 64:
        raise ValueError(_ERROR)
    ikm = bytes.fromhex(normalize_ckn(ckn))
    prk = hmac.new(salt.encode("utf-8"), ikm, hashlib.sha256).digest()
    info = label.encode("utf-8")
    expanded = b""
    previous = b""
    counter = 1
    while len(expanded) < length:
        previous = hmac.new(
            prk, previous + info + bytes([counter]), hashlib.sha256
        ).digest()
        expanded += previous
        counter += 1
    return expanded[:length].hex()


def select_cipher(offered, supported):
    """Return the strongest accepted GCM suite shared by both sides.

    Strength follows the canonical ``SUITES`` order (gcm-aes-256 >
    gcm-aes-xpn-128 > gcm-aes-128); the order in which either side lists its
    suites is irrelevant.  Only the three accepted GCM values are candidates,
    and a pair with no common accepted suite raises ``ValueError``.
    """
    offered_set = {item.lower() for item in offered}
    supported_set = {item.lower() for item in supported}
    for suite in SUITES:
        if suite in offered_set and suite in supported_set:
            return suite
    raise ValueError(_ERROR)


def elect_key_server(participants):
    """Elect the key server: lowest priority wins.

    Priority ties are broken by comparing the full secure channel identifier
    byte by byte.  A normalized SCI is twelve fixed-width lower case hex
    digits encoding six bytes, so lexicographic comparison of the strings is
    exactly the all-bytes comparison; the tail bytes alone must never decide.
    """
    if not participants:
        raise ValueError(_ERROR)
    cleaned = []
    for priority, sci in participants:
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise ValueError(_ERROR)
        if not 0 <= priority <= 255:
            raise ValueError(_ERROR)
        cleaned.append((priority, normalize_sci(sci)))
    winner_priority, winner_sci = cleaned[0]
    for priority, sci in cleaned[1:]:
        if priority < winner_priority or (
            priority == winner_priority and sci < winner_sci
        ):
            winner_priority, winner_sci = priority, sci
    return winner_sci


def replay_ok(window, lowest, pn):
    """Accept ``pn`` inside the half-open window ``[lowest, lowest + window)``.

    The lower edge is inclusive and the upper edge exclusive: a packet number
    below ``lowest`` is old/replayed, and ``pn == lowest + window`` is already
    outside the window.
    """
    for value in (window, lowest, pn):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if not 1 <= window <= MAX_WINDOW:
        raise ValueError(_ERROR)
    if lowest < 1 or pn < 1:
        raise ValueError(_ERROR)
    return lowest <= pn < lowest + window


def sak_state(state, event):
    """Return the successor SAK state for the four-state machine.

    pending --distribute--> distributed --install--> installed
    installed --rekey--> distributed ; installed --expire--> expired.
    ``expired`` is terminal: every further event is rejected, as is any
    transition not listed above.
    """
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the seven ordered stages and return one atomic result.

    Stage order is parse, ckn, cipher, election, replay, state, settle.  A
    failed stage returns immediately and every previously populated field
    keeps its value; neither ``ctx`` nor any earlier result field is mutated,
    so feeding the same input twice yields the same result.
    """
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
