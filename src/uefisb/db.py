"""UEFI Secure Boot signature database validation and image appraisal.

The appraisal walks six stages in fixed order:

``kek`` -> ``db`` (allow list) -> ``dbx`` (forbid list) -> ``timestamp``
-> ``policy`` (anti-rollback) -> ``load`` (match and decide).

A stage failure stops the run immediately and returns a rejection envelope
whose carried outputs (signer, image digest and signature version) are rolled
back to their empty values.  Input documents are never mutated and repeated
calls with the same document return identical results.
"""

from __future__ import annotations

import re

ERROR = "invalid secure boot database"
STAGES = ("kek", "db", "dbx", "timestamp", "policy", "load")
POLICIES = ("enforce", "audit")
TYPES = ("hash", "cert")
MAX_ENTRIES = 8
MAX_KEK = 4
MAX_TIME = (1 << 32) - 1
MAX_SERIAL = (1 << 64) - 1
HEX = frozenset("0123456789abcdef")
GUID_CHARS = frozenset("0123456789abcdef-")
# Owner/issuer identifiers are strict 8-4-4-4-12 lowercase-hex GUIDs.
GUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def valid_guid(value):
    """Check the strict ``8-4-4-4-12`` lowercase-hex textual GUID form."""
    text = _text(value, 36, 36)
    if GUID_RE.fullmatch(text) is None:
        raise ValueError(ERROR)
    return text


def profile(policy="enforce"):
    """Expose the vocabulary, the stage list and the budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "types": list(TYPES),
        "max_entries": MAX_ENTRIES,
        "max_kek": MAX_KEK,
    }


def parse_entry(entry):
    """Validate one signature database (db/dbx) entry.

    Hash entries carry exactly ``type/owner/value`` where ``value`` is the
    64-character lowercase SHA-256 digest.  Certificate entries additionally
    carry ``serial``, ``issuer`` and the inclusive-start/exclusive-end
    validity moments, with ``not_after`` strictly after ``not_before``.
    """
    if not isinstance(entry, dict):
        raise ValueError(ERROR)
    kind = entry.get("type")
    if kind not in TYPES:
        raise ValueError(ERROR)
    owner = valid_guid(entry.get("owner"))
    value = _hex(entry.get("value"), 64)
    if kind == "hash":
        if set(entry) != {"type", "owner", "value"}:
            raise ValueError(ERROR)
        return {"type": "hash", "owner": owner, "value": value}
    expected = {"type", "owner", "value", "serial", "issuer", "not_before", "not_after"}
    if set(entry) != expected:
        raise ValueError(ERROR)
    serial = _uint(entry["serial"], 1, MAX_SERIAL)
    issuer = valid_guid(entry["issuer"])
    not_before = _uint(entry["not_before"], 0, MAX_TIME)
    not_after = _uint(entry["not_after"], 0, MAX_TIME)
    if not_after <= not_before:
        raise ValueError(ERROR)
    return {
        "type": "cert",
        "owner": owner,
        "value": value,
        "serial": serial,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
    }


def owner_allowed(entry, owners):
    """A database entry's owner must appear in the KEK table.

    Returns the owner on success; raises ``ValueError`` when the entry claims
    an owner the KEK table does not contain (which rejects the whole library).
    """
    owner = entry["owner"]
    if owner not in owners:
        raise ValueError(ERROR)
    return owner


def cert_window(entry, timestamp):
    """Check that the appraisal time lies in the certificate validity window.

    The start is inclusive (``not_before <= t``) and the end is exclusive
    (``t < not_after``): the instant equal to ``not_after`` is already
    expired.  Non-certificate entries never have a usable window.
    """
    if entry["type"] != "cert":
        return False
    return entry["not_before"] <= timestamp < entry["not_after"]


def match_entry(entry, image):
    """Decide whether one database entry describes the image.

    Hash entries match on the image's 64-hex digest.  Certificate entries
    match only when both the serial number *and* the issuer GUID coincide
    (a serial match with a different issuer is not a match).  Certificate
    time-window validity is assessed separately via :func:`cert_window`.
    """
    if entry["type"] == "hash":
        return entry["value"] == image["sha256"]
    return entry["serial"] == image["serial"] and entry["issuer"] == image["issuer"]


def _reject(stage, reason, policy):
    """Build a rejection envelope with every carried output cleared."""
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "decision": "denied",
        "signer": "",
        "image_sha256": "",
        "svn": 0,
        "policy": policy,
    }


def _audited(image, svn, policy):
    """Lenient-policy report for an image with no matching allow entry."""
    return {
        "state": "accepted",
        "stage": "load",
        "reason": "",
        "stages": list(STAGES),
        "decision": "audited",
        "signer": "",
        "image_sha256": image["sha256"],
        "svn": svn,
        "policy": policy,
    }


def _allowed(entry, image, svn, policy):
    """Positive load report for a matched allow entry."""
    return {
        "state": "accepted",
        "stage": "load",
        "reason": "",
        "stages": list(STAGES),
        "decision": "allowed",
        "signer": entry["owner"],
        "image_sha256": image["sha256"],
        "svn": svn,
        "policy": policy,
    }


def run_boot(document, policy="enforce"):
    """Walk kek, db, dbx, timestamp, policy and load in order.

    Stage-level data problems become a cleared rejection envelope for the
    stage that failed; only the top-level document/policy contract raises
    ``ValueError``.  Revocation (dbx) is evaluated before allowance (db) and
    always wins.  Under ``audit`` a non-revoked image with no allow match is
    accepted as ``audited``; under ``enforce`` it is rejected at load.
    """
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    expected = {"kek", "db", "dbx", "timestamp", "image", "svn", "cached_svn"}
    if set(document) != expected:
        raise ValueError(ERROR)

    # Stage 1: KEK table — known owners that every library entry may claim.
    owners = set()
    try:
        kek = document["kek"]
        if not isinstance(kek, list) or not 1 <= len(kek) <= MAX_KEK:
            raise ValueError(ERROR)
        for item in kek:
            if not isinstance(item, dict) or set(item) != {"owner", "svn"}:
                raise ValueError(ERROR)
            owner = valid_guid(item["owner"])
            _uint(item["svn"], 0, MAX_TIME)
            owners.add(owner)
    except (ValueError, TypeError, KeyError):
        return _reject("kek", "kek_table", policy)

    # Stage 2: allow database (db).  Every entry must be well formed and its
    # declared owner must be a KEK owner; otherwise the whole library fails.
    try:
        db = document["db"]
        if not isinstance(db, list) or not 1 <= len(db) <= MAX_ENTRIES:
            raise ValueError(ERROR)
        database = [parse_entry(entry) for entry in db]
        for entry in database:
            owner_allowed(entry, owners)
    except (ValueError, TypeError, KeyError):
        return _reject("db", "db_table", policy)

    # Stage 3: forbid database (dbx), same shape/owner discipline.
    try:
        dbx = document["dbx"]
        if not isinstance(dbx, list) or len(dbx) > MAX_ENTRIES:
            raise ValueError(ERROR)
        revoked = [parse_entry(entry) for entry in dbx]
        for entry in revoked:
            owner_allowed(entry, owners)
    except (ValueError, TypeError, KeyError):
        return _reject("dbx", "dbx_table", policy)

    # Stage 4: appraisal timestamp and the three image identity segments.
    try:
        timestamp = _uint(document["timestamp"], 0, MAX_TIME)
        image = document["image"]
        if not isinstance(image, dict) or set(image) != {"sha256", "serial", "issuer"}:
            raise ValueError(ERROR)
        _hex(image["sha256"], 64)
        _uint(image["serial"], 0, MAX_SERIAL)
        valid_guid(image["issuer"])
    except (ValueError, TypeError, KeyError):
        return _reject("timestamp", "timestamp_window", policy)

    # Stage 5: version policy — the image signature version must not roll
    # back below the cached version (an absent cache imposes no floor).
    try:
        svn = _uint(document["svn"], 0, MAX_TIME)
        cached = document["cached_svn"]
        if cached is not None:
            cached = _uint(cached, 0, MAX_TIME)
            if svn < cached:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("policy", "anti_rollback", policy)

    # Stage 6: load decision.  Revocation is checked first and takes
    # priority over any allow match, in either policy mode.
    for entry in revoked:
        if match_entry(entry, image):
            return _reject("load", "image_revoked", policy)

    signed = None
    for entry in database:
        # Certificate allow entries are only usable inside their window;
        # the end instant is exclusive.
        if entry["type"] == "cert" and not cert_window(entry, timestamp):
            continue
        if match_entry(entry, image):
            signed = entry
            break

    if signed is not None:
        return _allowed(signed, image, svn, policy)

    if policy == "audit":
        return _audited(image, svn, policy)

    return _reject("load", "image_revoked", policy)
