"""Public smoke tests for ARC chain handling."""

from __future__ import annotations

import pytest

from arcseal import (
    chain_order,
    evaluate,
    parse_chain,
    parse_seal,
    seal_input,
    validate_seals,
)

B = "QUJDREVGR0hJSktMTU5PUA=="
OWN = "T1RIRVJTSUdOQVRVUkUxMjM0NQ=="


def seal(i=1, cv=None, b=None, s=None, d="example.com", a="rsa-sha256", t=1700000000, extra=""):
    if cv is None:
        cv = "none" if i == 1 else "pass"
    if b is None:
        b = "" if i == 1 else B
    if s is None:
        s = f"arc{i}"
    return f"i={i}; a={a}; t={t}; cv={cv}; d={d}; s={s}; b={b}{extra}"


def ams(i=1):
    return f"i={i}; a=rsa-sha256; d=example.com; s=sel; t=1700000000; h=from; bh=QUJD; b=QUJD"


def aar(i=1):
    return f"i={i}; mx.example.com; spf=pass"


def chain_headers(*indexes, seals=None):
    seals = seals or {}
    out = []
    for index in indexes:
        out.append(("ARC-Authentication-Results", aar(index)))
        out.append(("ARC-Message-Signature", ams(index)))
        out.append(("ARC-Seal", seals.get(index, seal(index))))
    return out


def test_seal_tags_are_strict() -> None:
    parsed = parse_seal(seal(2))
    assert parsed["i"] == 2
    assert parsed["cv"] == "pass"
    assert parsed["d"] == "example.com"
    assert parsed["signature"] == b"ABCDEFGHIJKLMNOP"
    assert parse_seal(seal(1))["cv"] == "none"
    with pytest.raises(ValueError):
        parse_seal(seal(2, extra="; t=1600000000"))
    with pytest.raises(ValueError):
        parse_seal("i=2; a=rsa-sha256; t=1700000000; cv=pass; d=example.com; s=arc2; b=")
    with pytest.raises(ValueError):
        parse_seal(seal(2, cv="maybe"))
    with pytest.raises(ValueError):
        parse_seal(seal(2).replace("i=2", "i=0"))


def test_chain_grouping_needs_all_three_headers() -> None:
    chain = parse_chain(chain_headers(1, 2))
    assert [item["i"] for item in chain] == [1, 2]
    assert chain[1]["seal"]["cv"] == "pass"
    assert chain[0]["ams"]["a"] == "rsa-sha256"
    duplicate = chain_headers(1, 2) + [("ARC-Seal", seal(2))]
    with pytest.raises(ValueError):
        parse_chain(duplicate)
    partial = [("ARC-Seal", seal(1)), ("ARC-Authentication-Results", aar(1))]
    with pytest.raises(ValueError):
        parse_chain(partial)
    assert parse_chain(chain_headers(1) + [("Received", "by mx")])[0]["i"] == 1


def test_chain_order_is_contiguous_and_ascending() -> None:
    assert chain_order(parse_chain(chain_headers(1, 2, 3))) == [1, 2, 3]
    with pytest.raises(ValueError):
        chain_order(parse_chain(chain_headers(1, 3)))
    with pytest.raises(ValueError):
        chain_order(parse_chain(chain_headers(2, 1)))
    with pytest.raises(ValueError):
        chain_order([])


def test_cv_rules_for_first_and_latest_seal() -> None:
    first_pass = parse_chain(chain_headers(1, seals={1: seal(1, cv="pass")}))
    with pytest.raises(ValueError):
        validate_seals(first_pass)
    latest_fail = parse_chain(chain_headers(1, 2, seals={2: seal(2, cv="fail")}))
    with pytest.raises(ValueError):
        validate_seals(latest_fail)
    middle_none = parse_chain(chain_headers(1, 2, 3, seals={2: seal(2, cv="none")}))
    with pytest.raises(ValueError):
        validate_seals(middle_none)
    ok = parse_chain(chain_headers(1, 2))
    assert validate_seals(ok) == 2
    assert evaluate(chain_headers(1, 2))["verdict"] == "pass"


def test_seal_input_runs_from_the_newest_lower_seal() -> None:
    chain = parse_chain(chain_headers(1, 2, 3, seals={3: seal(3, b=OWN)}))
    material = seal_input(3, chain)
    assert material.count("arc-seal:") == 3
    assert material.startswith("arc-seal:i=2;")
    assert material.index("s=arc2") < material.index("s=arc1")
    own = material.rsplit("arc-seal:", 1)[1]
    assert "b=" in own
    assert OWN not in own
    assert B not in own
    assert material.endswith("\r\n")