"""Public acceptance tests for EUDI wallet trust evaluation."""

from __future__ import annotations

import pytest

from euditrust import (
    STAGES,
    check_disclosure,
    check_entity,
    check_policy,
    compile_trust_list,
    decide,
    profile,
    run_trust,
    verify_chain,
)

RP = "https://rp.example"
ROOT = "CN=EUDI Root"
FP = "0123456789abcdef" * 4


def anchor(**over):
    raw = {"kid": "root-01", "subject": ROOT, "fingerprint": FP}
    raw.update(over)
    return raw


def registration(**over):
    raw = {
        "entity": RP,
        "status": "active",
        "entitlements": ["given_name", "family_name"],
        "purposes": ["identification"],
    }
    raw.update(over)
    return raw


def trust(**over):
    raw = {
        "rp_entity": RP,
        "anchors": [anchor()],
        "registrations": [registration()],
        "purposes": ["authentication", "identification"],
        "algorithms": ["es256", "ps256"],
        "skew": 2,
        "max_lifetime": 600,
    }
    raw.update(over)
    return {"trust": raw}


def chain(algorithm="es256", root_issuer=ROOT):
    return [
        {"subject": "CN=Wallet", "issuer": "CN=Wallet Issuer", "algorithm": algorithm},
        {"subject": "CN=Wallet Issuer", "issuer": "CN=Trust Root", "algorithm": algorithm},
        {"subject": "CN=Trust Root", "issuer": root_issuer, "algorithm": algorithm},
    ]


def statement(**over):
    raw = {"purpose": "identification", "fields": ["given_name"], "issued_at": 1000, "valid_for": 300}
    raw.update(over)
    return raw


def listed(**over):
    return compile_trust_list(trust(**over))


def chained(**over):
    return verify_chain(listed(**over), chain())


def entitied(**over):
    return check_entity(chained(**over))


def disclosed(**over):
    return check_disclosure(entitied(), statement(**over))


def test_trust_list_bounds_and_fingerprint():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["anchors"] == [1, 3]
    assert front["chain"] == [1, 4]
    assert front["fields"] == [1, 4]
    assert front["purposes"] == ["authentication", "identification", "signature"]
    assert front["algorithms"] == ["es256", "es384", "ps256"]
    assert listed()["state"] == "listed"

    with pytest.raises(ValueError):
        compile_trust_list(trust(anchors=[]))
    with pytest.raises(ValueError):
        compile_trust_list(trust(anchors=[anchor(fingerprint="A" * 64)]))


def test_chain_algorithm_and_anchor():
    with pytest.raises(ValueError):
        verify_chain(listed(), chain(algorithm="md5"))

    assert chained()["depth"] == 3
    stray = verify_chain(listed(), chain(root_issuer="CN=Stray Root"))
    assert stray["state"] == "skipped" and stray["reason"] == "anchor"


def test_suspended_or_revoked_entity_is_refused():
    assert entitied()["state"] == "entitied"
    revoked = verify_chain(listed(registrations=[registration(status="revoked")]), chain())
    state = check_entity(revoked)
    assert state["state"] == "skipped" and state["reason"] == "status"


def test_purpose_requires_registration_grant():
    state = check_disclosure(
        entitied(purposes=["authentication", "identification", "signature"]),
        statement(purpose="signature"),
    )
    assert state["state"] == "skipped" and state["reason"] == "entitlement"

    unknown = check_disclosure(entitied(), statement(purpose="billing"))
    assert unknown["state"] == "skipped" and unknown["reason"] == "purpose"


def test_decision_lifetime_is_bounded():
    first = run_trust(trust(), chain(), statement(), 1100)
    assert first["state"] == "decided" and first["stages"] == list(STAGES)
    assert first["lifetime"] == 200 and first["expires_at"] == 1300
    assert first["decision"].startswith("trust_") and len(first["decision"]) == 30
    assert first == run_trust(trust(), chain(), statement(), 1100)