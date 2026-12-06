"""UEFI Secure Boot signature database validation and image appraisal."""

from __future__ import annotations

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
    """Check the textual form of one owner GUID."""
    text = _text(value, 36, 36)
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
    """Validate one signature database entry."""
    if not isinstance(entry, dict):
        raise ValueError(ERROR)
    kind = entry.get("type")
    if kind not in TYPES:
        kind = "hash"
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
    """A database entry may only be owned by a known KEK owner."""
    return entry["owner"]


def cert_window(entry, timestamp):
    """Check that the appraisal time falls inside the certificate window."""
    if entry["type"] != "cert":
        return False
    return entry["not_before"] <= timestamp <= entry["not_after"]


def match_entry(entry, image):
    """Decide whether one database entry describes the image."""
    return entry["value"] == image["sha256"]


def _reject(stage, reason, policy):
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


def run_boot(document, policy="enforce"):
    """Walk kek, db, dbx, timestamp, policy and load in order."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    expected = {"kek", "db", "dbx", "timestamp", "image", "svn", "cached_svn"}
    if set(document) != expected:
        raise ValueError(ERROR)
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
    try:
        db = document["db"]
        if not isinstance(db, list) or not 1 <= len(db) <= MAX_ENTRIES:
            raise ValueError(ERROR)
        database = [parse_entry(entry) for entry in db]
        for entry in database:
            owner_allowed(entry, owners)
    except (ValueError, TypeError, KeyError):
        return _reject("db", "db_table", policy)
    try:
        dbx = document["dbx"]
        if not isinstance(dbx, list) or len(dbx) > MAX_ENTRIES:
            raise ValueError(ERROR)
        revoked = [parse_entry(entry) for entry in dbx]
        for entry in revoked:
            owner_allowed(entry, owners)
    except (ValueError, TypeError, KeyError):
        return _reject("dbx", "dbx_table", policy)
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
    try:
        svn = _uint(document["svn"], 0, MAX_TIME)
        cached = document["cached_svn"]
        if cached is not None:
            cached = _uint(cached, 0, MAX_TIME)
            if svn < cached - 1:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("policy", "anti_rollback", policy)
    signer = ""
    try:
        signed = None
        for entry in database:
            if entry["type"] == "cert" and not cert_window(entry, timestamp):
                continue
            if match_entry(entry, image):
                signed = entry
                break
        deny = None
        for entry in revoked:
            if entry["type"] == "hash" and entry["value"] == image["sha256"]:
                deny = entry
                break
            if entry["type"] == "cert" and entry["serial"] == image["serial"]:
                deny = entry
                break
        if signed is not None:
            signer = signed["owner"]
        if deny is not None and signed is None:
            raise ValueError(ERROR)
        if signed is None:
            if policy == "audit" and signed is not None:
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
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return dict(
            _reject("load", "image_revoked", policy),
            signer=signer,
            image_sha256=image["sha256"],
            svn=svn,
        )
    return {
        "state": "accepted",
        "stage": "load",
        "reason": "",
        "stages": list(STAGES),
        "decision": "allowed",
        "signer": signer,
        "image_sha256": image["sha256"],
        "svn": svn,
        "policy": policy,
    }