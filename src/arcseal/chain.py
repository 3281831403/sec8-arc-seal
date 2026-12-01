"""ARC chain assembly, seal ordering and chain validation.

An ARC set has three headers per instance: ARC-Authentication-Results,
ARC-Message-Signature and ARC-Seal, all sharing the same ``i`` value.  Instances
are numbered 1..N without gaps and appear in that order.  The seal at i=1 must
carry ``cv=none``, later seals carry ``pass`` or ``fail``, and the newest seal
must be ``pass``.  The seal input lists the lower seals newest first and always
ends with the seal being computed, with only its ``b=`` value removed.

Acceptance runs in the fixed stage order assembly -> numbering -> cv ->
material -> settle.  A failure at any stage yields a result whose
``count``/``latest``/``seal_input`` stay at their empty defaults; the caller's
header list is never mutated.
"""

from __future__ import annotations

import base64

SIGNATURE_ALGORITHMS = ("rsa-sha256", "ed25519-sha256")
CV_VALUES = ("none", "pass", "fail")
MAX_INSTANCES = 50
_ERROR = "invalid arc chain"

_KINDS = {
    "arc-seal": "seal",
    "arc-message-signature": "ams",
    "arc-authentication-results": "aar",
}
_REQUIRED_PARTS = ("aar", "ams", "seal")


def _tags(text, strict=True):
    tags = {}
    for part in str(text).split(";"):
        part = part.strip()
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = "".join(value.split())
        if not separator:
            if strict:
                raise ValueError(_ERROR)
            continue
        if not key:
            raise ValueError(_ERROR)
        # A repeated tag name inside one header is malformed; the later value
        # must never silently overwrite the earlier one.
        if key in tags:
            raise ValueError(_ERROR)
        tags[key] = value
    return tags


def parse_seal(text):
    """Parse one ARC-Seal value and validate its tags."""
    tags = _tags(text)
    for key in ("i", "a", "t", "cv", "d", "s", "b"):
        if key not in tags:
            raise ValueError(_ERROR)
    index_text = tags["i"]
    if not index_text.isdigit() or not 1 <= int(index_text) <= MAX_INSTANCES:
        raise ValueError(_ERROR)
    index = int(index_text)
    if tags["a"].lower() not in SIGNATURE_ALGORITHMS:
        raise ValueError(_ERROR)
    if tags["cv"].lower() not in CV_VALUES:
        raise ValueError(_ERROR)
    if not tags["t"].isdigit():
        raise ValueError(_ERROR)
    if not tags["d"] or not tags["s"]:
        raise ValueError(_ERROR)
    try:
        signature = base64.b64decode(tags["b"], validate=True) if tags["b"] else b""
    except (ValueError, TypeError):
        raise ValueError(_ERROR) from None
    # i=1 is the genesis seal and may carry an empty b=; every later seal
    # carries a signature of at least 16 decoded bytes.
    if index > 1 and len(signature) < 16:
        raise ValueError(_ERROR)
    return {
        "i": index,
        "a": tags["a"].lower(),
        "t": int(tags["t"]),
        "cv": tags["cv"].lower(),
        "d": tags["d"].lower(),
        "s": tags["s"],
        "b": tags["b"],
        "signature": signature,
        "raw": str(text).strip(),
    }


def parse_chain(headers):
    """Group ARC headers into instances, keeping their document order.

    Every ``i`` must have exactly one AAR, one AMS and one ARC-Seal.  A second
    header of the same kind for the same ``i`` is malformed rather than an
    overwrite.  Non-ARC headers are ignored; ARC headers are never skipped.
    """
    slots = {}
    order = []
    for name, value in headers:
        lowered = str(name).strip().lower()
        if lowered not in _KINDS:
            continue
        # AAR values may contain bare authserv-id tokens without '='; the other
        # ARC header types are strict tag lists.
        tags = _tags(value, strict=lowered != "arc-authentication-results")
        if "i" not in tags or not tags["i"].isdigit():
            raise ValueError(_ERROR)
        index = int(tags["i"])
        slot = slots.get(index)
        if slot is None:
            slot = {"i": index}
            slots[index] = slot
            order.append(index)
        part = _KINDS[lowered]
        if part in slot:
            raise ValueError(_ERROR)
        slot[part] = parse_seal(value) if part == "seal" else tags
    if not slots:
        raise ValueError(_ERROR)
    instances = [slots[index] for index in order]
    for instance in instances:
        if any(part not in instance for part in _REQUIRED_PARTS):
            raise ValueError(_ERROR)
    return instances


def chain_order(chain):
    """Return the instance numbers; they must be exactly 1..N in message order.

    A gap, a duplicate number or a descending/out-of-order sequence is an
    invalid chain and is rejected before any signature material is built.
    """
    indexes = [instance["i"] for instance in chain]
    if not indexes:
        raise ValueError(_ERROR)
    expected = list(range(1, len(indexes) + 1))
    if indexes != expected:
        raise ValueError(_ERROR)
    return indexes


def validate_seals(chain):
    """Enforce the position-dependent cv rules and return the newest number."""
    if not chain:
        raise ValueError(_ERROR)
    for instance in chain:
        seal = instance["seal"]
        if int(instance["i"]) == 1:
            # The genesis seal always carries cv=none.
            if seal["cv"] != "none":
                raise ValueError(_ERROR)
        elif seal["cv"] == "none":
            # cv=none is only legal at i=1; any later none is rejected.
            raise ValueError(_ERROR)
        # i>1 cv is restricted to pass/fail by parse_seal's vocabulary.
    # The newest (last in numbering/document order) seal must be pass; a fail
    # there invalidates the whole chain, while a fail in a middle seal is fine.
    if chain[-1]["seal"]["cv"] != "pass":
        raise ValueError(_ERROR)
    return int(chain[-1]["i"])


def _without_b(text):
    """Blank the value of the b= tag while keeping the tag name and all others."""
    parts = []
    for part in str(text).split(";"):
        key, separator, _ = part.partition("=")
        if separator and key.strip().lower() == "b":
            parts.append(key + "=")
        else:
            parts.append(part)
    return ";".join(parts)


def _unfold(raw):
    # Header folding can embed CRLF inside a value; material uses the unfolded
    # single-line header text.
    return "".join(str(raw).split("\r\n"))


def seal_input(index, chain):
    """Build the seal input for ``index``.

    Lower-numbered seals are emitted newest (largest i) first with their b=
    values untouched, followed by the seal being computed itself, whose b=
    value is erased but whose tag name and remaining tags are retained.  Every
    line is prefixed with ``arc-seal:`` and terminated by CRLF.
    """
    index = int(index)
    below = [instance for instance in chain if int(instance["i"]) < index]
    below.sort(key=lambda instance: int(instance["i"]), reverse=True)
    chunks = []
    for instance in below:
        chunks.append("arc-seal:" + _unfold(instance["seal"]["raw"]) + "\r\n")
    own = next(instance for instance in chain if int(instance["i"]) == index)
    own_text = _without_b(_unfold(own["seal"]["raw"]))
    chunks.append("arc-seal:" + own_text + "\r\n")
    return "".join(chunks)


def evaluate(headers):
    """Run the fixed acceptance pipeline and settle only on full success.

    Stages: assembly (parse_chain, including seal tag checks) -> numbering
    (chain_order) -> cv (validate_seals) -> material (seal_input) -> settle.
    On any failure the returned dict keeps count=0, latest=None and
    seal_input=None; the input list is never modified and repeated calls on
    the same list return field-identical results.
    """
    result = {
        "verdict": "fail",
        "stage": "parse",
        "reason": "malformed",
        "count": 0,
        "latest": None,
        "seal_input": None,
    }
    try:
        chain = parse_chain(headers)
    except (ValueError, TypeError, KeyError):
        return result

    result["stage"] = "order"
    result["reason"] = "order"
    try:
        chain_order(chain)
    except (ValueError, TypeError):
        return result

    result["stage"] = "cv"
    result["reason"] = "cv"
    try:
        latest_index = validate_seals(chain)
    except (ValueError, TypeError, KeyError):
        return result

    result["stage"] = "input"
    result["reason"] = "seal_input"
    try:
        material = seal_input(latest_index, chain)
    except (ValueError, TypeError, KeyError, StopIteration):
        return result

    # All stages passed: write the acceptance outputs exactly once, at settle.
    result["verdict"] = "pass"
    result["stage"] = "settle"
    result["reason"] = ""
    result["count"] = len(chain)
    result["latest"] = latest_index
    result["seal_input"] = material
    return result
