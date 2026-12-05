"""SHA-256 integrity for evidence.

Hashes must be reproducible across processes, so we define a single canonical
byte serialization: UTF-8 JSON with sorted keys, no non-ASCII escaping, and
``(,)/(:)`` separators. Evidence payloads are JSON primitives (str/dict/int/
float/bool/None) produced by the collectors, so this is deterministic; the
``default=str`` fallback is only a safety net for accidental datetime leakage
and must never be relied upon for the canonical form.
"""
import hashlib
import json
from typing import Any

_CANONICAL_ENCODING = "utf-8"


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    ).encode(_CANONICAL_ENCODING)


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def compute_request_hash(request_data: Any) -> str:
    return sha256_hex(request_data or {})


def compute_response_hash(response_data: Any) -> str:
    return sha256_hex(response_data or {})


def compute_content_hash(
    request_data: Any,
    response_data: Any,
    raw_data: Any,
    observation: Any,
) -> str:
    """Hash over the complete, order-stable evidence payload."""
    payload = {
        "request": request_data or {},
        "response": response_data or {},
        "raw": raw_data or {},
        "observation": observation or {},
    }
    return sha256_hex(payload)


def compute_all_hashes(
    request_data: Any,
    response_data: Any,
    raw_data: Any,
    observation: Any,
) -> dict[str, str]:
    return {
        "request_hash": compute_request_hash(request_data),
        "response_hash": compute_response_hash(response_data),
        "content_hash": compute_content_hash(request_data, response_data, raw_data, observation),
    }


def verify_hashes(
    request_data: Any,
    response_data: Any,
    raw_data: Any,
    observation: Any,
    *,
    request_hash: str,
    response_hash: str,
    content_hash: str,
) -> dict[str, bool]:
    """Return per-field and overall integrity check results."""
    expected = compute_all_hashes(request_data, response_data, raw_data, observation)
    return {
        "request_hash_ok": expected["request_hash"] == request_hash,
        "response_hash_ok": expected["response_hash"] == response_hash,
        "content_hash_ok": expected["content_hash"] == content_hash,
        "valid": (
            expected["request_hash"] == request_hash
            and expected["response_hash"] == response_hash
            and expected["content_hash"] == content_hash
        ),
    }
