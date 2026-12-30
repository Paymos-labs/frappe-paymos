# SPDX-License-Identifier: MIT
"""Fail-closed Paymos ``X-Webhook-Signature`` verifier, framing validator,
and bounded/pluggable deduplication processor with lock release on hook error.

Wire specification (``contract.json``):
- Header: strictly ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]``
- Signed payload: ``{t}.{raw_utf8_body_bytes}``
- Constant-time ``hmac.compare_digest`` across EVERY ``(secret, v1)`` pair with
  zero early exit (supports dual-``v1=`` headers and dual-secret rotation via
  ``webhook_secret`` + ``previous_webhook_secret``).
- Uniform ``401 invalid_webhook_signature`` RFC 9457 ProblemDetails regardless
  of whether the signing secret is missing, misconfigured, or mismatched.
- Hard ``1 MiB`` body bound, duplicate/framing header rejection, and atomic
  dedup claim that ALWAYS releases the claim when downstream hook execution raises.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Optional, Protocol, Union

from .catalog import (
    DEFAULT_MAX_DEDUP_EVENTS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    JSON_CONTENT_TYPE,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    MAX_WEBHOOK_BODY_BYTES,
    MAX_WEBHOOK_HEADER_LENGTH,
    MAX_WEBHOOK_JSON_DEPTH,
    MAX_WEBHOOK_SECRETS,
    MAX_WEBHOOK_SIGNATURES,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event_type,
)
from .problem import (
    PaymosWebhookPayloadError,
    PaymosWebhookSignatureError,
    build_problem_details,
    internal_error_problem,
    invalid_payload_problem,
    invalid_request_body_problem,
    invalid_webhook_signature_problem,
    method_not_allowed_problem,
    payload_too_large_problem,
    project_mismatch_problem,
    unsupported_media_type_problem,
)
from .redact import reject_json_constant

logger = logging.getLogger(__name__)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]

_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*$", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_FORBIDDEN_SECRET_PREFIXES = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "wgt_",
)
_MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS = 18


class EventDeduplicationStore(Protocol):
    """Protocol for atomic webhook ``event_id`` deduplication stores."""

    def claim(self, event_id: str, event: Mapping[str, Any], *, timestamp: int) -> bool:
        """Atomically claim ``event_id``; return ``True`` if newly claimed, ``False`` if duplicate."""
        ...

    def mark_processed(self, event_id: str) -> None:
        """Finalize ``event_id`` after all downstream hooks succeed."""
        ...

    def release(self, event_id: str) -> None:
        """Release ``event_id`` claim when downstream hook execution fails so Paymos can retry."""
        ...


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: Optional[str] = None
    message: str = ""
    timestamp: Optional[int] = None
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    matched_signature: Optional[str] = None
    signature_count: int = 0
    skew_seconds: Optional[int] = None


def _contains_lone_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    if _contains_lone_surrogate(value):
        return None
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _to_required_bytes(body: Any) -> Optional[bytes]:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return _encode_utf8_or_none(body)
    return None


def _validate_single_secret(secret: object) -> Optional[bytes]:
    if not isinstance(secret, str) or not secret or secret != secret.strip():
        return None
    if secret == "whsec_":
        return None
    if _NON_VISIBLE_ASCII_RE.search(secret):
        return None
    lower = secret.lower()
    if any(lower.startswith(prefix) for prefix in _FORBIDDEN_SECRET_PREFIXES):
        return None
    return _encode_utf8_or_none(secret)


def classify_webhook_secret_environment(secret: object) -> Optional[str]:
    """Return ``'live'`` or ``'test'`` for explicitly prefixed ``whsec_live_``/``whsec_test_`` secrets."""
    if not isinstance(secret, str):
        return None
    lower = secret.strip().lower()
    if lower.startswith("whsec_live_"):
        return "live"
    if lower.startswith("whsec_test_"):
        return "test"
    return None


def _resolve_webhook_environment_parity(
    secrets: Optional[SecretInput],
    expected_is_test: Optional[bool],
) -> tuple[Optional[bool], bool]:
    """Resolve effective ``expected_is_test`` and detect explicit ``whsec_*`` environment conflicts."""
    if expected_is_test is not None and type(expected_is_test) is not bool:
        return None, True

    candidates: list[object]
    if isinstance(secrets, str):
        candidates = [secrets]
    elif isinstance(secrets, Sequence) and not isinstance(secrets, (bytes, bytearray, memoryview)):
        candidates = list(secrets)
    else:
        candidates = []

    explicit_envs: set[str] = set()
    for item in candidates:
        env = classify_webhook_secret_environment(item)
        if env is not None:
            explicit_envs.add(env)

    if len(explicit_envs) > 1:
        return None, True

    if len(explicit_envs) == 1:
        secret_is_test = next(iter(explicit_envs)) == "test"
        if expected_is_test is not None and secret_is_test is not expected_is_test:
            return None, True
        return secret_is_test, False

    return expected_is_test, False


def _normalize_secrets(secret: Optional[SecretInput]) -> Optional[list[bytes]]:
    """Normalize a single secret or sequence of rotated secrets into deduplicated UTF-8 bytes."""
    if secret is None:
        return None
    if isinstance(secret, str):
        candidates: list[Any] = [secret]
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        candidates = list(secret)
    else:
        return None

    if not candidates or len(candidates) > MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[bytes] = []
    seen: set[bytes] = set()
    for item in candidates:
        key_bytes = _validate_single_secret(item)
        if key_bytes is None:
            return None
        if key_bytes not in seen:
            seen.add(key_bytes)
            encoded.append(key_bytes)
    return encoded if encoded else None


def _check_json_depth_iterative(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    raise ValueError("JSON nesting depth exceeded")
            elif ch == "}" or ch == "]":
                if depth > 0:
                    depth -= 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key")
        obj[key] = val
    return obj


def _validate_parsed_json_tree(root: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if _contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
            for k, v in node.items():
                if isinstance(k, str) and _contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
            for item in node:
                stack.append((item, next_depth))


def strict_json_loads(text: str, *, max_depth: int = MAX_WEBHOOK_JSON_DEPTH) -> Any:
    """Strictly parse JSON: rejects duplicate keys, NaN/Infinity, surrogates, and excessive depth."""
    if not isinstance(text, str) or _contains_lone_surrogate(text):
        raise ValueError("Invalid JSON text")
    _check_json_depth_iterative(text, max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=reject_json_constant,
    )
    _validate_parsed_json_tree(parsed, max_depth)
    return parsed


def _iter_header_items(headers: Any) -> list[tuple[str, Any]]:
    """Extract all ``(name, value)`` pairs, preserving duplicates on Werkzeug Headers objects."""
    if headers is None:
        return []
    to_wsgi_list = getattr(headers, "to_wsgi_list", None)
    if callable(to_wsgi_list):
        return [(str(k), v) for k, v in to_wsgi_list()]
    getlist = getattr(headers, "getlist", None)
    keys_fn = getattr(headers, "keys", None)
    if callable(getlist) and callable(keys_fn):
        seen_lower: set[str] = set()
        out: list[tuple[str, Any]] = []
        for raw_key in keys_fn():
            key_str = str(raw_key)
            lk = key_str.lower()
            if lk in seen_lower:
                continue
            seen_lower.add(lk)
            for item in getlist(key_str):
                out.append((key_str, item))
        return out
    if isinstance(headers, Mapping):
        return list(headers.items())
    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        out_seq: list[tuple[str, Any]] = []
        for entry in headers:
            if isinstance(entry, tuple) and len(entry) == 2:
                out_seq.append((entry[0], entry[1]))
        return out_seq
    return []


def _collect_header_values(headers: Any, target_lower: str) -> Optional[list[str]]:
    """Collect all string values for a header name case-insensitively (None on invalid value type)."""
    values: list[str] = []
    for key, value in _iter_header_items(headers):
        if not isinstance(key, str) or not key.isascii():
            continue
        if key.lower() != target_lower:
            continue
        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, int) and not isinstance(value, bool):
            values.append(str(value))
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, str):
                    values.append(item)
                elif isinstance(item, int) and not isinstance(item, bool):
                    values.append(str(item))
                else:
                    return None
        else:
            return None
    return values


def extract_signature_header(headers: Any) -> Optional[str]:
    """Extract the single canonical ``X-Webhook-Signature`` header case-insensitively.

    Never reads non-canonical header aliases. Rejects missing, empty,
    duplicate, or multi-valued signature headers.
    """
    values = _collect_header_values(headers, WEBHOOK_SIGNATURE_HEADER.lower())
    if values is None or len(values) != 1 or not values[0]:
        return None
    return values[0]


def parse_webhook_signature_header(header: Optional[str]) -> Optional[ParsedWebhookHeader]:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={lower_hex64}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: Optional[int] = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            if len(value) > 19:
                return None
            parsed_ts = int(value)
            if parsed_ts <= 0 or parsed_ts > MAX_PAYMOS_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over ``{timestamp}.{raw_body}``."""
    secret_bytes = _validate_single_secret(secret)
    if secret_bytes is None:
        raise ValueError("Webhook secret must be a valid non-empty printable ASCII secret.")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > MAX_PAYMOS_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be an integer between 1 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
        )
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: Optional[str] = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret.strip():
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> WebhookVerificationResult:
    """Offline fail-closed Paymos ``X-Webhook-Signature`` verification.

    Evaluates EVERY ``(secret, candidate_v1)`` pair in constant time using
    ``hmac.compare_digest`` without early exit.
    """
    secret_bytes_list = _normalize_secrets(secret)
    if secret_bytes_list is None:
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="At least one valid webhook signing secret is required.",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook raw_body must be bytes or valid UTF-8 string.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook replay tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds <= 0
            or now_seconds > MAX_PAYMOS_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message=(
                f"Webhook timestamp skew ({skew}s) exceeds the "
                f"{tolerance_seconds}s replay window."
            ),
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_payload = parsed.timestamp_str.encode("ascii") + b"." + raw_bytes
    expected_digests = [
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
        for key_bytes in secret_bytes_list
    ]
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    # Constant-time comparison across ALL (secret, candidate) pairs without early exit.
    matched = 0
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    matched_sig: Optional[str] = None
    for secret_idx, expected_digest in enumerate(expected_digests):
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(candidate_digest, expected_digest):
                matched |= 1
                if matched_index is None:
                    matched_index = sig_idx
                    matched_secret_index = secret_idx
                    matched_sig = parsed.signatures[sig_idx]

    if matched == 1 and matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_secret_index=matched_secret_index,
            matched_signature=matched_sig,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature did not match payload bytes.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> bool:
    """Return True iff the Paymos ``X-Webhook-Signature`` header is valid for ``raw_body``."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    ).valid


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
    require_known_event_type: bool = False,
) -> dict[str, Any]:
    """Verify ``X-Webhook-Signature`` over exact raw bytes, then decode & validate envelope JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    )
    if not result.valid:
        raise PaymosWebhookSignatureError(
            result.reason or "signature_mismatch",
            result.message or "Webhook signature verification failed.",
            timestamp=result.timestamp,
            skew_seconds=result.skew_seconds,
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise PaymosWebhookPayloadError("invalid_utf8", "Webhook body must be valid UTF-8.")

    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise PaymosWebhookPayloadError(
            "invalid_utf8", "Webhook body is not valid UTF-8."
        ) from None

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = strict_json_loads(json_text, max_depth=MAX_WEBHOOK_JSON_DEPTH)
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise PaymosWebhookPayloadError(
            "invalid_json", "Webhook body is not valid JSON."
        ) from None

    if not isinstance(parsed, dict):
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook payload must be a JSON object."
        )

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if (
        not isinstance(event_id, str)
        or not event_id
        or event_id != event_id.strip()
        or len(event_id) > 140
        or _CONTROL_OR_LINE_SEP_RE.search(event_id)
    ):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            "Webhook event_id must be a non-empty string without surrounding whitespace or control characters.",
        )
    if (
        not isinstance(event_type, str)
        or not event_type
        or event_type != event_type.strip()
        or len(event_type) > 128
        or _CONTROL_OR_LINE_SEP_RE.search(event_type)
    ):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            "Webhook event_type must be a non-empty string without surrounding whitespace or control characters.",
        )
    if require_known_event_type and not is_webhook_event_type(event_type):
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Unsupported Paymos webhook event_type."
        )
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook version must be a positive integer."
        )
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at < 0
        or occurred_at > MAX_PAYMOS_UNIX_TIMESTAMP
    ):
        raise PaymosWebhookPayloadError(
            "invalid_payload",
            "Webhook occurred_at must be a valid Unix timestamp.",
        )
    if not isinstance(data, dict):
        raise PaymosWebhookPayloadError(
            "invalid_payload", "Webhook data must be a JSON object."
        )

    return parsed


class EventDeduplicator:
    """Thread-safe bounded FIFO deduplication store implementing ``EventDeduplicationStore``."""

    def __init__(self, max_entries: int = DEFAULT_MAX_DEDUP_EVENTS) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, tuple[int, str]] = OrderedDict()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def contains(self, event_id: str) -> bool:
        with self._lock:
            return event_id in self._seen

    def claim(self, event_id: str, event: Mapping[str, Any], *, timestamp: int) -> bool:
        """Atomically claim ``event_id`` if unseen; return ``True`` if new, ``False`` if duplicate."""
        _ = (event,)
        with self._lock:
            if event_id in self._seen:
                return False
            self._seen[event_id] = (int(timestamp), "processing")
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
            return True

    def mark_processed(self, event_id: str) -> None:
        with self._lock:
            entry = self._seen.get(event_id)
            if entry is not None:
                self._seen[event_id] = (entry[0], "processed")

    def release(self, event_id: str) -> None:
        """Release ``event_id`` claim when downstream hook execution raises."""
        with self._lock:
            self._seen.pop(event_id, None)

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


def parse_and_validate_framing_headers(
    headers: Any,
    *,
    max_body_bytes: int = MAX_WEBHOOK_BODY_BYTES,
) -> tuple[Optional[int], Optional[tuple[str, int, dict[str, str]]]]:
    """Validate RFC 9112 framing headers and return ``(parsed_content_length, error_response)``."""
    cl_values = _collect_header_values(headers, "content-length")
    te_values = _collect_header_values(headers, "transfer-encoding")
    ct_values = _collect_header_values(headers, "content-type")

    if cl_values is None or te_values is None or ct_values is None:
        return None, invalid_request_body_problem().to_http_response()

    # Normalize single exact WSGI empty CONTENT_LENGTH="" placeholder (Nginx/Gunicorn),
    # while still rejecting whitespace ("   ") or multi-value ["", ""] / ["10", ""].
    if cl_values == [""]:
        cl_values = []

    # Reject RFC 9112 §6.3 CL + TE smuggling combination.
    if cl_values and te_values:
        return None, invalid_request_body_problem(
            "Conflicting Content-Length and Transfer-Encoding headers are not allowed."
        ).to_http_response()

    # Validate Transfer-Encoding if present (exact single 'chunked' token only).
    if te_values:
        if len(te_values) != 1 or te_values[0].strip().lower() != "chunked":
            return None, invalid_request_body_problem(
                "Unsupported or duplicate Transfer-Encoding header."
            ).to_http_response()

    # Validate Content-Length if present (reject duplicate / comma-folded / malformed).
    parsed_cl: Optional[int] = None
    if cl_values:
        if len(cl_values) > 1 or "," in cl_values[0]:
            return None, invalid_request_body_problem(
                "Duplicate or comma-folded Content-Length headers are not allowed."
            ).to_http_response()
        clean = cl_values[0].strip()
        if not clean or not clean.isascii() or not clean.isdigit():
            return None, invalid_request_body_problem(
                "Malformed Content-Length header."
            ).to_http_response()
        significant = clean.lstrip("0") or "0"
        if len(significant) > _MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS:
            return None, payload_too_large_problem().to_http_response()
        parsed_cl = int(significant)
        if parsed_cl > max_body_bytes:
            return None, payload_too_large_problem().to_http_response()

    # Validate Content-Type if present (single application/json media type; reject empty/duplicate).
    if ct_values:
        if len(ct_values) > 1 or "," in ct_values[0]:
            return None, invalid_request_body_problem(
                "Duplicate Content-Type headers are not allowed."
            ).to_http_response()
        media_type = ct_values[0].split(";", 1)[0].strip().lower()
        if not media_type or media_type != "application/json":
            return None, unsupported_media_type_problem().to_http_response()

    return parsed_cl, None


def validate_framing_headers(
    headers: Any,
    *,
    max_body_bytes: int = MAX_WEBHOOK_BODY_BYTES,
) -> Optional[tuple[str, int, dict[str, str]]]:
    """Validate HTTP framing headers (``Content-Length``, ``Transfer-Encoding``, ``Content-Type``).

    Returns an RFC 9457 ``(body, status, headers)`` error tuple if invalid, or ``None`` if valid.
    """
    _, err = parse_and_validate_framing_headers(headers, max_body_bytes=max_body_bytes)
    return err


def _is_project_scoped_event(event_type: str, data_obj: Any) -> bool:
    """Return True iff the webhook event is project-scoped (invoices, channels, or refunds).

    Ordinary merchant-level ``withdrawal.*`` events do not carry a ``project_id``,
    whereas refund events (which carry ``type == 'refund'`` or ``invoice_id``),
    ``invoice.*``, and ``payment_channel.*`` events are project-scoped.
    """
    if event_type.startswith(("invoice.", "payment_channel.")):
        return True
    if isinstance(data_obj, Mapping):
        if data_obj.get("type") == "refund" or data_obj.get("invoice_id") is not None:
            return True
    return False


def _json_ok_response(
    payload: Mapping[str, Any], status: int = 200
) -> tuple[str, int, dict[str, str]]:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    headers = {
        "Content-Type": JSON_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return (body, status, headers)


class WebhookProcessor:
    """Framework-agnostic fail-closed Paymos webhook HTTP processor.

    Returns ``(body_json, status_code, headers)`` with strict RFC 9457
    ``ProblemDetails`` on every error and zero secret-presence oracles.
    """

    def __init__(
        self,
        *,
        max_body_bytes: int = MAX_WEBHOOK_BODY_BYTES,
        store: Optional[EventDeduplicationStore] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or max_body_bytes < 1
            or max_body_bytes > MAX_WEBHOOK_BODY_BYTES
        ):
            raise ValueError(
                f"max_body_bytes must be an integer between 1 and {MAX_WEBHOOK_BODY_BYTES}."
            )
        self._max_body_bytes = max_body_bytes
        self._store: EventDeduplicationStore = (
            store if store is not None else EventDeduplicator()
        )
        self._clock: Callable[[], int] = clock if clock is not None else (lambda: int(time.time()))
        self._inflight_guard = threading.Lock()
        self._inflight_locks: dict[str, tuple[threading.Lock, int]] = {}

    @property
    def max_body_bytes(self) -> int:
        return self._max_body_bytes

    @property
    def store(self) -> EventDeduplicationStore:
        return self._store

    @contextmanager
    def _event_lock(self, event_id: str) -> Iterator[None]:
        """Serialize concurrent in-process deliveries of the same ``event_id`` without leaking locks."""
        with self._inflight_guard:
            entry = self._inflight_locks.get(event_id)
            if entry is None:
                ev_lock = threading.Lock()
                self._inflight_locks[event_id] = (ev_lock, 1)
            else:
                ev_lock, count = entry
                self._inflight_locks[event_id] = (ev_lock, count + 1)

        ev_lock.acquire()
        try:
            yield
        finally:
            ev_lock.release()
            with self._inflight_guard:
                cur_lock, count = self._inflight_locks[event_id]
                if count <= 1:
                    self._inflight_locks.pop(event_id, None)
                else:
                    self._inflight_locks[event_id] = (cur_lock, count - 1)

    def process_http_request(
        self,
        *,
        method: str,
        headers: Any,
        raw_body: Union[bytes, bytearray, memoryview, None],
        secrets: Optional[SecretInput],
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        expected_project_id: Optional[str] = None,
        require_project_id: bool = False,
        expected_is_test: Optional[bool] = None,
        enabled: bool = True,
        store: Optional[EventDeduplicationStore] = None,
        on_event: Optional[Callable[[dict[str, Any]], None]] = None,
        now_seconds: Optional[int] = None,
    ) -> tuple[str, int, dict[str, str]]:
        """Verify and process an incoming Paymos webhook HTTP request."""
        if not isinstance(method, str) or method.upper() != "POST":
            return method_not_allowed_problem().to_http_response(extra_headers={"Allow": "POST"})

        parsed_cl, framing_err = parse_and_validate_framing_headers(
            headers, max_body_bytes=self._max_body_bytes
        )
        if framing_err is not None:
            return framing_err

        if not isinstance(raw_body, (bytes, bytearray, memoryview)):
            return invalid_request_body_problem().to_http_response()

        raw_bytes = bytes(raw_body)
        if len(raw_bytes) > self._max_body_bytes:
            return payload_too_large_problem().to_http_response()

        if parsed_cl is not None and parsed_cl != len(raw_bytes):
            return invalid_request_body_problem(
                "Content-Length does not match request body length."
            ).to_http_response()

        signature_header = extract_signature_header(headers)
        resolved_now = self._clock() if now_seconds is None else now_seconds

        try:
            event = parse_webhook_event(
                raw_bytes,
                signature_header,
                secrets,
                tolerance_seconds=tolerance_seconds,
                now_seconds=resolved_now,
            )
        except PaymosWebhookSignatureError as exc:
            logger.warning("Paymos webhook rejected during signature verification (%s).", exc.reason)
            return invalid_webhook_signature_problem().to_http_response()
        except PaymosWebhookPayloadError as exc:
            logger.warning("Paymos webhook rejected during payload validation (%s).", exc.reason)
            if exc.reason in ("invalid_utf8", "invalid_json"):
                return invalid_request_body_problem().to_http_response()
            return invalid_payload_problem().to_http_response()

        # Check enabled kill-switch ONLY AFTER cryptographic signature verification
        # succeeds (zero config/enabled oracle to unauthenticated callers).
        if not enabled:
            return build_problem_details(
                503,
                "integration_disabled",
                "Paymos Crypto Payments is disabled.",
                title="Service Unavailable",
            ).to_http_response()

        # Fail-closed environment parity check (whsec_live_/whsec_test_ prefix + strict
        # boolean data.is_test) strictly BEFORE claiming event_id dedup or firing hooks.
        resolved_expected_is_test, env_conflict = _resolve_webhook_environment_parity(
            secrets, expected_is_test
        )
        data_obj = event.get("data")
        raw_is_test = data_obj.get("is_test") if isinstance(data_obj, dict) else None
        if (
            env_conflict
            or type(raw_is_test) is not bool
            or (
                resolved_expected_is_test is not None
                and raw_is_test is not resolved_expected_is_test
            )
        ):
            logger.warning("Paymos webhook rejected: environment mismatch.")
            return build_problem_details(
                403,
                "environment_mismatch",
                "Webhook environment does not match the configured Paymos environment.",
                title="Forbidden",
            ).to_http_response()

        event_id = str(event["event_id"])
        event_type = str(event["event_type"])

        # Project isolation check (constant-time UTF-8 comparison):
        # - Always enforce match when project_id IS present on any event.
        # - When project_id is absent and require_project_id=True, enforce presence
        #   ONLY for project-scoped events (invoice.*, payment_channel.*, refunds),
        #   allowing ordinary merchant-level withdrawal.* webhooks.
        clean_expected = expected_project_id.strip() if isinstance(expected_project_id, str) else ""
        if clean_expected:
            expected_bytes = _encode_utf8_or_none(clean_expected)
            data_obj = event.get("data")
            raw_proj = data_obj.get("project_id") if isinstance(data_obj, dict) else None
            if raw_proj is None and "project_id" in event:
                raw_proj = event.get("project_id")

            if raw_proj is not None:
                actual_bytes = (
                    _encode_utf8_or_none(raw_proj.strip()) if isinstance(raw_proj, str) else None
                )
                if (
                    expected_bytes is None
                    or actual_bytes is None
                    or not hmac.compare_digest(actual_bytes, expected_bytes)
                ):
                    logger.warning("Paymos webhook rejected: project_id mismatch.")
                    return project_mismatch_problem().to_http_response()
            elif require_project_id and _is_project_scoped_event(event_type, data_obj):
                logger.warning("Paymos webhook rejected: missing required project_id.")
                return project_mismatch_problem().to_http_response()

        parsed_sig = parse_webhook_signature_header(signature_header)
        sig_ts = parsed_sig.timestamp if parsed_sig is not None else resolved_now

        # Attach non-secret verification metadata for persistence stores without mutating payload.
        store_meta = dict(event)
        store_meta["_signature_timestamp"] = sig_ts
        store_meta["_payload_sha256"] = hashlib.sha256(raw_bytes).hexdigest()

        active_store = store if store is not None else self._store

        with self._event_lock(event_id):
            claimed = active_store.claim(event_id, store_meta, timestamp=resolved_now)
            if not claimed:
                return _json_ok_response(
                    {
                        "status": "duplicate",
                        "event_id": event_id,
                        "event_type": event_type,
                    },
                    status=200,
                )

            try:
                if on_event is not None:
                    on_event(event)
                active_store.mark_processed(event_id)
            except Exception as exc:
                # Release deduplication lock so Paymos retries can succeed cleanly.
                try:
                    active_store.release(event_id)
                except Exception:
                    logger.error(
                        "Failed to release Paymos webhook lock after %s.",
                        type(exc).__name__,
                    )
                logger.error(
                    "Paymos webhook handler raised %s while handling %s.",
                    type(exc).__name__,
                    event_type,
                )
                return internal_error_problem(
                    code="webhook_handler_error",
                    detail="Webhook processing failed.",
                ).to_http_response()

        return _json_ok_response(
            {
                "status": "accepted",
                "event_id": event_id,
                "event_type": event_type,
            },
            status=200,
        )
