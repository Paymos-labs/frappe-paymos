# SPDX-License-Identifier: MIT
"""RFC 9457 Problem Details builder/parser, exception hierarchy, and Retry-After parser.

Every HTTP error emitted by ``paymos_payments`` endpoints strictly conforms to RFC 9457:
- ``Content-Type: application/problem+json; charset=utf-8``
- ``type: https://paymos.io/docs/errors/codes#<code>``
- ``X-Content-Type-Options: nosniff``
- ``Cache-Control: no-store``
- Zero raw exception strings or secret disclosures.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Optional
from urllib.parse import urlsplit

from .catalog import (
    MAX_CHECKOUT_URL_LENGTH,
    MAX_PARSED_RETRY_AFTER_SECONDS,
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    PROBLEM_CONTENT_TYPE,
    PROBLEM_TYPE_PREFIX,
)
from .redact import (
    redact_secrets,
    reject_json_constant,
    sanitize_headers,
    scrub_control_chars,
)

MAX_PROBLEM_ERRORS = 50
MAX_PROBLEM_TEXT_LENGTH = 512

_PROBLEM_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$", re.ASCII)
_SAFE_FRAGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$", re.ASCII)
_PRINTABLE_ASCII_RE = re.compile(r"^[\x21-\x7e]+$", re.ASCII)
_ANCHORED_SECRET_PREFIX_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|whsec_)",
    re.IGNORECASE | re.ASCII,
)

HTTP_STATUS_TITLES: Mapping[int, str] = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    410: "Gone",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    422: "Unprocessable Content",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


def is_valid_problem_type_uri(uri: Any) -> bool:
    """Allowlist RFC 9457 ``type`` URIs: ``about:blank`` or validated ``https://paymos.io/...``."""
    if not isinstance(uri, str) or not uri or len(uri) > MAX_CHECKOUT_URL_LENGTH:
        return False
    if uri == "about:blank":
        return True
    if not _PRINTABLE_ASCII_RE.fullmatch(uri) or any(
        ch in uri for ch in ("\\", "?", "@", "<", ">", '"', "'", "`")
    ):
        return False

    try:
        parsed = urlsplit(uri)
    except ValueError:
        return False

    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or ":" in parsed.netloc
        or parsed.netloc.lower() != "paymos.io"
        or (parsed.hostname or "").lower() != "paymos.io"
        or parsed.query != ""
    ):
        return False

    if "//" in parsed.path or ".." in parsed.path.split("/"):
        return False

    if parsed.fragment and not _SAFE_FRAGMENT_RE.fullmatch(parsed.fragment):
        return False
    if _ANCHORED_SECRET_PREFIX_RE.search(uri) is not None:
        return False
    return True


def _clean_text(value: str, secrets: Sequence[str]) -> str:
    cleaned = scrub_control_chars(redact_secrets(value, secrets)).strip()
    if len(cleaned) > MAX_PROBLEM_TEXT_LENGTH:
        return cleaned[:MAX_PROBLEM_TEXT_LENGTH]
    return cleaned


def parse_retry_after_seconds(
    headers: Optional[Mapping[str, str]],
    *,
    now: Optional[float] = None,
    max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
) -> Optional[float]:
    """Parse HTTP ``Retry-After`` (delta-seconds or HTTP-date) into bounded non-negative seconds."""
    if not headers:
        return None
    raw_value: Optional[str] = None
    for key, val in headers.items():
        if str(key).lower() == "retry-after":
            raw_value = str(val).strip()
            break
    if not raw_value:
        return None

    cap = (
        max(0.0, float(max_delay_seconds))
        if math.isfinite(max_delay_seconds)
        else MAX_RETRY_DELAY_SECONDS
    )

    if raw_value.isascii() and raw_value.isdigit():
        significant = raw_value.lstrip("0") or "0"
        if len(significant) > 10:
            return min(MAX_PARSED_RETRY_AFTER_SECONDS, cap)
        try:
            seconds = float(int(significant))
        except (ValueError, OverflowError):
            return None
        return min(max(0.0, seconds), cap)

    try:
        dt = parsedate_to_datetime(raw_value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            return None
        delta = max(0.0, dt.timestamp() - now_ts)
        return min(delta, cap)
    except (TypeError, ValueError, OverflowError):
        return None


def problem_response_headers(
    extra_headers: Optional[Mapping[str, str]] = None,
) -> dict[str, str]:
    """Return mandatory RFC 9457 ProblemDetails HTTP response headers."""
    headers: dict[str, str] = {
        "Content-Type": PROBLEM_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    if extra_headers:
        for key, value in extra_headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if "\r" in key or "\n" in key or "\r" in value or "\n" in value:
                continue
            if key.lower() in ("content-type", "x-content-type-options", "cache-control"):
                continue
            headers[key] = value
    return headers


@dataclass(frozen=True)
class ProblemDetails:
    """RFC 9457 Paymos Problem Details payload."""

    type: str
    status: int
    title: Optional[str] = None
    detail: Optional[str] = None
    code: Optional[str] = None
    field: Optional[str] = None
    instance: Optional[str] = None
    trace_id: Optional[str] = None
    errors: tuple[dict[str, Any], ...] = ()

    def to_dict(self, *, omit_none: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {}
        pairs = (
            ("type", self.type),
            ("title", self.title),
            ("status", self.status),
            ("detail", self.detail),
            ("code", self.code),
            ("field", self.field),
            ("instance", self.instance),
            ("trace_id", self.trace_id),
        )
        for key, value in pairs:
            if value is not None or not omit_none:
                result[key] = value
        if self.errors or not omit_none:
            result["errors"] = [dict(item) for item in self.errors]
        return result

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(omit_none=True),
            separators=(",", ":"),
            ensure_ascii=False,
        )

    def to_http_response(
        self,
        *,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> tuple[str, int, dict[str, str]]:
        """Serialize to ``(body_json, status_code, headers)`` with strict RFC 9457 headers."""
        return (self.to_json(), int(self.status), problem_response_headers(extra_headers))


def build_problem_details(
    status: int,
    code: str,
    detail: str,
    *,
    title: Optional[str] = None,
    field: Optional[str] = None,
    instance: Optional[str] = None,
    errors: Sequence[Mapping[str, Any]] = (),
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Construct a strict RFC 9457 ``ProblemDetails`` with canonical Paymos error type URI."""
    if isinstance(status, bool) or not isinstance(status, int) or not (400 <= status <= 599):
        raise ValueError("ProblemDetails status must be an integer between 400 and 599.")
    if not isinstance(code, str) or not _PROBLEM_CODE_RE.fullmatch(code):
        raise ValueError("ProblemDetails code must match ^[a-z0-9][a-z0-9_.-]{0,63}$.")

    resolved_title = (
        title if isinstance(title, str) and title.strip() else HTTP_STATUS_TITLES.get(status, "Error")
    )

    safe_errors: list[dict[str, Any]] = []
    for item in list(errors)[:MAX_PROBLEM_ERRORS]:
        if not isinstance(item, Mapping):
            continue
        entry: dict[str, Any] = {}
        item_code = item.get("code")
        if isinstance(item_code, str) and _PROBLEM_CODE_RE.fullmatch(item_code):
            entry["code"] = item_code
        item_field = item.get("field")
        if isinstance(item_field, str) and item_field.strip():
            entry["field"] = _clean_text(item_field, secrets)
        item_msg = item.get("message")
        if isinstance(item_msg, str) and item_msg.strip():
            entry["message"] = _clean_text(item_msg, secrets)
        if entry:
            safe_errors.append(entry)

    return ProblemDetails(
        type=f"{PROBLEM_TYPE_PREFIX}{code}",
        status=status,
        title=_clean_text(resolved_title, secrets),
        detail=_clean_text(str(detail), secrets),
        code=code,
        field=_clean_text(field, secrets) if isinstance(field, str) and field.strip() else None,
        instance=(
            _clean_text(instance, secrets)
            if isinstance(instance, str) and instance.strip()
            else None
        ),
        errors=tuple(safe_errors),
    )


def invalid_webhook_signature_problem() -> ProblemDetails:
    """Uniform 401 RFC 9457 ProblemDetails (zero secret-presence or failure-reason oracle)."""
    return build_problem_details(
        401,
        "invalid_webhook_signature",
        "The X-Webhook-Signature header is missing or invalid.",
        title="Unauthorized",
    )


def method_not_allowed_problem(detail: str = "Only POST requests are accepted.") -> ProblemDetails:
    return build_problem_details(405, "method_not_allowed", detail, title="Method Not Allowed")


def payload_too_large_problem(
    detail: str = "Request body exceeds the maximum allowed size.",
) -> ProblemDetails:
    return build_problem_details(413, "payload_too_large", detail, title="Payload Too Large")


def unsupported_media_type_problem(
    detail: str = "Content-Type must be application/json.",
) -> ProblemDetails:
    return build_problem_details(
        415, "unsupported_media_type", detail, title="Unsupported Media Type"
    )


def invalid_request_body_problem(
    detail: str = "The request body or HTTP framing headers are invalid.",
) -> ProblemDetails:
    return build_problem_details(400, "invalid_request_body", detail, title="Bad Request")


def invalid_payload_problem(
    detail: str = "The verified webhook payload is not a valid Paymos event envelope.",
) -> ProblemDetails:
    return build_problem_details(400, "invalid_payload", detail, title="Bad Request")


def project_mismatch_problem() -> ProblemDetails:
    return build_problem_details(
        403,
        "project_mismatch",
        "Webhook project_id does not match the configured Paymos project.",
        title="Forbidden",
    )


def forbidden_problem(
    detail: str = "System Manager permission is required for this action.",
) -> ProblemDetails:
    return build_problem_details(403, "forbidden", detail, title="Forbidden")


def validation_problem(
    detail: str = "One or more request parameters failed validation.",
    *,
    field: Optional[str] = None,
    errors: Sequence[Mapping[str, Any]] = (),
) -> ProblemDetails:
    return build_problem_details(
        400,
        "validation_failed",
        detail,
        title="Bad Request",
        field=field,
        errors=errors,
    )


def internal_error_problem(
    code: str = "webhook_handler_error",
    detail: str = "Webhook processing failed.",
) -> ProblemDetails:
    return build_problem_details(500, code, detail, title="Internal Server Error")


def parse_problem_details(
    raw_body: str,
    http_status: Optional[int] = None,
    *,
    secrets: Sequence[str] = (),
) -> Optional[ProblemDetails]:
    """Strictly parse an RFC 9457 ProblemDetails JSON response body with secret redaction."""
    if not isinstance(raw_body, str) or len(raw_body) > MAX_RESPONSE_BYTES or not raw_body.strip():
        return None
    if http_status is not None:
        if (
            isinstance(http_status, bool)
            or not isinstance(http_status, int)
            or not (400 <= http_status <= 599)
        ):
            return None

    try:
        parsed = json.loads(raw_body, parse_constant=reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    body_status = parsed.get("status")
    if body_status is not None:
        if (
            isinstance(body_status, bool)
            or not isinstance(body_status, int)
            or not (400 <= body_status <= 599)
        ):
            return None
        if http_status is not None and body_status != http_status:
            return None

    resolved_status = body_status if body_status is not None else http_status
    if resolved_status is None or not (400 <= resolved_status <= 599):
        return None

    raw_type = parsed.get("type")
    if raw_type is None:
        problem_type = "about:blank"
    elif is_valid_problem_type_uri(raw_type):
        problem_type = raw_type
    else:
        return None

    raw_code = parsed.get("code")
    if raw_code is None:
        code: Optional[str] = None
    elif isinstance(raw_code, str) and _PROBLEM_CODE_RE.fullmatch(raw_code):
        code = raw_code
    else:
        return None

    title = (
        (_clean_text(parsed["title"], secrets) or None)
        if isinstance(parsed.get("title"), str) and parsed["title"].strip()
        else None
    )
    detail = (
        (_clean_text(parsed["detail"], secrets) or None)
        if isinstance(parsed.get("detail"), str) and parsed["detail"].strip()
        else None
    )
    field = (
        (_clean_text(parsed["field"], secrets) or None)
        if isinstance(parsed.get("field"), str) and parsed["field"].strip()
        else None
    )
    instance = (
        (_clean_text(parsed["instance"], secrets) or None)
        if isinstance(parsed.get("instance"), str) and parsed["instance"].strip()
        else None
    )
    trace_id = (
        (_clean_text(parsed["trace_id"], secrets) or None)
        if isinstance(parsed.get("trace_id"), str) and parsed["trace_id"].strip()
        else None
    )

    safe_errors: list[dict[str, Any]] = []
    raw_errors = parsed.get("errors")
    if raw_errors is not None:
        if not isinstance(raw_errors, list):
            return None
        for item in raw_errors[:MAX_PROBLEM_ERRORS]:
            if not isinstance(item, dict):
                continue
            entry: dict[str, Any] = {}
            item_code = item.get("code")
            if isinstance(item_code, str) and _PROBLEM_CODE_RE.fullmatch(item_code):
                entry["code"] = item_code
            item_field = item.get("field")
            if isinstance(item_field, str) and item_field.strip():
                cleaned_field = _clean_text(item_field, secrets)
                if cleaned_field:
                    entry["field"] = cleaned_field
            elif item_field is None and "field" in item:
                entry["field"] = None
            item_message = item.get("message")
            if isinstance(item_message, str) and item_message.strip():
                cleaned_msg = _clean_text(item_message, secrets)
                if cleaned_msg:
                    entry["message"] = cleaned_msg
            if entry.get("code") or entry.get("message"):
                safe_errors.append(entry)

    has_marker = any(v is not None for v in (title, detail, code)) or bool(safe_errors)
    if not has_marker:
        return None

    return ProblemDetails(
        type=problem_type,
        status=resolved_status,
        title=title,
        detail=detail,
        code=code,
        field=field,
        instance=instance,
        trace_id=trace_id,
        errors=tuple(safe_errors),
    )


class PaymosError(Exception):
    """Base exception for Paymos Frappe integration with automatic secret redaction."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "paymos_error",
        secrets: Sequence[str] = (),
    ) -> None:
        self.error_code = error_code if _PROBLEM_CODE_RE.fullmatch(error_code) else "paymos_error"
        self.message = scrub_control_chars(redact_secrets(str(message), secrets))
        super().__init__(self.message)

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}(error_code={self.error_code!r}, message={self.message!r})"


class PaymosConfigurationError(PaymosError):
    """Raised when settings, credentials, API host, or request arguments are invalid."""

    def __init__(self, message: str, *, secrets: Sequence[str] = ()) -> None:
        super().__init__(message, error_code="configuration_error", secrets=secrets)


class PaymosRedirectError(PaymosError):
    """Raised when an HTTP 3xx redirect is refused fail-closed."""

    def __init__(self, status: int, *, secrets: Sequence[str] = ()) -> None:
        self.status = int(status)
        super().__init__(
            f"Paymos API returned unexpected HTTP {self.status} redirect; redirects are disabled.",
            error_code="redirect_refused",
            secrets=secrets,
        )


class PaymosResponseTooLargeError(PaymosError):
    """Raised when an HTTP response exceeds the bounded byte cap."""

    def __init__(
        self,
        limit_bytes: int = MAX_RESPONSE_BYTES,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.limit_bytes = int(limit_bytes)
        super().__init__(
            f"Paymos API response exceeded maximum size limit ({self.limit_bytes} bytes).",
            error_code="response_too_large",
            secrets=secrets,
        )


class PaymosTransportError(PaymosError):
    """Raised on network, TLS, timeout, or protocol errors (never leaks raw exception text)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "transport_error",
        secrets: Sequence[str] = (),
    ) -> None:
        super().__init__(message, error_code=error_code, secrets=secrets)


class PaymosApiError(PaymosError):
    """Raised when the Paymos Merchant API returns a non-2xx HTTP status."""

    def __init__(
        self,
        status: int,
        raw_body: str = "",
        headers: Optional[Mapping[str, str]] = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = int(status)
        self.headers = sanitize_headers(headers, secrets)
        raw_text = raw_body if isinstance(raw_body, str) else ""
        self.raw_body = redact_secrets(raw_text, secrets)
        self.problem = parse_problem_details(
            self.raw_body,
            http_status=self.status if 400 <= self.status <= 599 else None,
            secrets=secrets,
        )
        self.problem_type = self.problem.type if self.problem else None
        self.title = self.problem.title if self.problem else None
        self.detail = self.problem.detail if self.problem else None
        self.code = self.problem.code if self.problem else None
        self.field = self.problem.field if self.problem else None
        self.trace_id = self.problem.trace_id if self.problem else None
        self.errors = self.problem.errors if self.problem else ()

        summary = self.detail or self.title or self.code or f"HTTP {self.status}"
        msg = f"Paymos API HTTP {self.status}"
        if self.code:
            msg += f" ({self.code})"
        msg += f": {summary}"
        super().__init__(
            msg,
            error_code=self.code or f"http_{self.status}",
            secrets=secrets,
        )

    @property
    def retry_after_seconds(self) -> Optional[int]:
        seconds = parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


class PaymosWebhookSignatureError(PaymosError):
    """Raised when ``X-Webhook-Signature`` verification or replay protection fails."""

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        timestamp: Optional[int] = None,
        skew_seconds: Optional[int] = None,
        secrets: Sequence[str] = (),
    ) -> None:
        self.reason = reason
        self.timestamp = timestamp
        self.skew_seconds = skew_seconds
        super().__init__(message, error_code="invalid_webhook_signature", secrets=secrets)


class PaymosWebhookPayloadError(PaymosError):
    """Raised when a verified webhook payload is invalid UTF-8, JSON, or envelope."""

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.reason = reason
        super().__init__(message, error_code=reason, secrets=secrets)
