"""Canonical, unambiguous encodings for sensing records.

Every variable-length field is length-prefixed, so no two distinct records can
produce the same byte string (no field-boundary shifting), and integers have
fixed widths.
"""
import hashlib
import json

RECORD_DOMAIN = b"chainsense.record.v1"
MAX_UINT64 = 2**64 - 1
MAX_UINT256 = 2**256 - 1


def canonical_json(payload) -> bytes:
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def payload_digest(payload) -> bytes:
    """SHA-256 of the canonical payload; this is what clients sign."""
    return hashlib.sha256(canonical_json(payload)).digest()


def encode_fields(*fields: bytes) -> bytes:
    out = bytearray()
    for field in fields:
        if not isinstance(field, (bytes, bytearray)):
            raise TypeError("fields must be bytes")
        if len(field) > 0xFFFFFFFF:
            raise ValueError("field too long")
        out += len(field).to_bytes(4, "big")
        out += field
    return bytes(out)


def _uint(value, width, maximum, name) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < 0 or value > maximum:
        raise ValueError(f"{name} out of range")
    return value.to_bytes(width, "big")


def signature_bytes(signature: str) -> bytes:
    raw = bytes.fromhex(signature.removeprefix("0x"))
    if len(raw) != 65:
        raise ValueError("signature must be 65 bytes")
    return raw


def encode_record(record: dict) -> bytes:
    """Encode the signed fields of a record: client_id, payload, timestamp, nonce, signature."""
    return encode_fields(
        RECORD_DOMAIN,
        record["client_id"].encode("utf-8"),
        canonical_json(record["payload"]),
        _uint(record["timestamp_ms"], 8, MAX_UINT64, "timestamp_ms"),
        _uint(record["nonce"], 32, MAX_UINT256, "nonce"),
        signature_bytes(record["signature"]),
    )
