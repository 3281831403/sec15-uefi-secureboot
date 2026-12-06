"""Public smoke tests for the Secure Boot database reader."""

from __future__ import annotations

import hashlib

import pytest

from uefisb import (
    STAGES,
    cert_window,
    match_entry,
    owner_allowed,
    parse_entry,
    profile,
    run_boot,
    valid_guid,
)

OWNER = "11111111-1111-1111-1111-111111111111"
ISSUER = "22222222-2222-2222-2222-222222222222"
OTHER = "33333333-3333-3333-3333-333333333333"
IMAGE = hashlib.sha256(b"image").hexdigest()
CERT = hashlib.sha256(b"cert").hexdigest()


def hash_entry(owner=OWNER, value=IMAGE):
    return {"type": "hash", "owner": owner, "value": value}


def cert_entry(owner=OWNER, value=CERT, serial=7, issuer=ISSUER, not_before=100, not_after=200):
    return {
        "type": "cert",
        "owner": owner,
        "value": value,
        "serial": serial,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
    }


def document(db=None, dbx=None, kek=None, timestamp=150, svn=3, cached=None):
    return {
        "kek": kek if kek is not None else [{"owner": OWNER, "svn": 1}],
        "db": db if db is not None else [hash_entry()],
        "dbx": dbx if dbx is not None else [],
        "timestamp": timestamp,
        "image": {"sha256": IMAGE, "serial": 7, "issuer": ISSUER},
        "svn": svn,
        "cached_svn": cached,
    }


def test_profile_and_guid_shape():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["types"] == ["hash", "cert"]
    assert valid_guid(OWNER) == OWNER
    with pytest.raises(ValueError):
        valid_guid("GGGGGGGG-GGGG-GGGG-GGGG-GGGGGGGGGGGG")
    with pytest.raises(ValueError):
        valid_guid("11111111111111111111111111111111")


def test_entry_types_and_shapes():
    assert parse_entry(hash_entry())["type"] == "hash"
    assert parse_entry(cert_entry())["serial"] == 7
    with pytest.raises(ValueError):
        parse_entry({"type": "x509", "owner": OWNER, "value": IMAGE})
    with pytest.raises(ValueError):
        parse_entry({"type": "hash", "owner": OWNER, "value": "ab"})
    with pytest.raises(ValueError):
        parse_entry(dict(cert_entry(), not_after=100))


def test_certificate_window_boundaries():
    entry = parse_entry(cert_entry(not_before=100, not_after=200))
    assert cert_window(entry, 100) is True
    assert cert_window(entry, 199) is True
    assert cert_window(entry, 200) is False
    assert cert_window(hash_entry(), 150) is False


def test_owner_must_be_known_kek():
    entry = parse_entry(cert_entry())
    assert owner_allowed(entry, {OWNER}) == OWNER
    with pytest.raises(ValueError):
        owner_allowed(entry, {OTHER})


def test_enforce_and_audit_decisions():
    allowed = run_boot(document())
    assert allowed["decision"] == "allowed" and allowed["signer"] == OWNER
    untrusted = run_boot(document(db=[hash_entry(value=CERT)]))
    assert untrusted["stage"] == "load"
    audited = run_boot(document(db=[hash_entry(value=CERT)]), policy="audit")
    assert audited["state"] == "accepted" and audited["decision"] == "audited"