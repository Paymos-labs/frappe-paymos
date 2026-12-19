# SPDX-License-Identifier: MIT
"""Hardened zero-dependency stdlib HTTPS client for Paymos Merchant API v1.

Security controls:
- Locked strictly to the single canonical API host ``https://api.paymos.io``
  shared by Production (``pk_live_*`` / ``rk_live_*``) and Sandbox
  (``pk_test_*`` / ``rk_test_*``).
- TLS 1.2+ enforced via ``ssl.create_default_context()``.
- ``ProxyHandler({})`` avoids silently forwarding signed Authorization headers
  to unexpected environment proxies.
- Custom ``NoRedirectHandler`` refuses all HTTP ``3xx`` responses fail-closed.
- ``Accept-Encoding: identity`` + strict ``Content-Length`` consistency checks +
  bounded 4 MiB streaming response cap + wall-clock timeout deadline.
- Linear-time secret redaction and zero raw transport exception leaks.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, Optional, Union
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_ALLOWED_RETRIES,
    MAX_PAGE_LIMIT,
    MAX_PAYMOS_UNIX_TIMESTAMP,
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MIN_PAGE_LIMIT,
    MIN_TIMEOUT_SECONDS,
    REFUND_MODES,
    REQUEST_TIMESTAMP_HEADER,
    SANDBOX_REFUND_STATUSES,
    USER_AGENT,
    is_crypto_asset,
    is_deposit_network,
    is_invoice_status,
    is_supported_currency,
    is_withdrawal_network,
    validate_checkout_url,
    validate_currency_amount,
    validate_resource_id,
)
from .problem import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTransportError,
    parse_retry_after_seconds,
)
from .redact import mask_api_key, reject_json_constant
from .signer import (
    build_canonical_query,
    encode_path_segment,
    normalize_raw_query,
    sign_request_headers,
    validate_request_path,
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(test|live)_[\x21-\x39\x3b-\x7e]+$", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(test|live)_[\x21-\x7e]+$", re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:pk|rk|whsec|rs)_", re.IGNORECASE | re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_SIGNED_DECIMAL_RE = re.compile(r"^-?(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_CURRENCY_CODE_RE = re.compile(r"^[A-Z0-9]{2,16}$", re.ASCII)
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]+$", re.ASCII)
_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PRINTABLE_ASCII_RE = re.compile(r"^[\x21-\x7e]+$", re.ASCII)
_RESPONSE_CHUNK_SIZE = 65_536
_MAX_PRODUCT_QUANTITY = 2_147_483_647
_MAX_PRODUCT_TITLE_LEN = 200
_MAX_PRODUCT_DESCRIPTION_LEN = 2_000
_MAX_EXTERNAL_ORDER_ID_LEN = 128
_MAX_CLIENT_ID_LEN = 200
_SANDBOX_DEPOSIT_STAGES = ("confirming", "reorged", "confirmed")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib handler that refuses all HTTP 3xx redirects fail-closed."""

    def http_error_302(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        _ = (msg,)
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are disabled",
            headers,
            fp,
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        _ = (msg, newurl)
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are disabled",
            headers,
            fp,
        )


def validate_canonical_base_url(raw_url: object) -> str:
    """Strictly lock the Paymos API origin to ``https://api.paymos.io``."""
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > 64
        or not _PRINTABLE_ASCII_RE.fullmatch(raw_url)
        or any(ch in raw_url for ch in ("\\", "?", "#", "@", "%"))
    ):
        raise PaymosConfigurationError(
            f"base_url is strictly locked to the canonical Paymos API host {API_BASE_URL}."
        )
    normalized = raw_url[:-1] if raw_url.endswith("/") else raw_url
    try:
        parsed = urlsplit(normalized)
    except ValueError:
        raise PaymosConfigurationError(
            f"base_url is strictly locked to the canonical Paymos API host {API_BASE_URL}."
        ) from None

    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or ":" in parsed.netloc
        or (parsed.hostname or "").lower() != "api.paymos.io"
        or parsed.netloc.lower() != "api.paymos.io"
        or parsed.path != ""
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise PaymosConfigurationError(
            f"base_url is strictly locked to {API_BASE_URL} "
            "(both Production and Sandbox share this single host)."
        )
    return API_BASE_URL


def validate_api_key(api_key: Any) -> tuple[str, str, str]:
    """Validate Paymos API key and return ``(key, key_type, environment)``."""
    if not isinstance(api_key, str) or not api_key:
        raise PaymosConfigurationError(
            "api_key must be a Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*)."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise PaymosConfigurationError(
            "api_key must start with pk_live_, pk_test_, rk_live_, or rk_test_ "
            "followed by printable ASCII characters without whitespace or ':'."
        )
    prefix, env = match.group(1), match.group(2)
    key_type = "payment" if prefix == "pk" else "payout"
    return api_key, key_type, env


def validate_api_secret(api_secret: Any, expected_env: str) -> str:
    """Validate Paymos API signing secret (``sk_test_*`` or ``sk_live_*``) matching environment."""
    if not isinstance(api_secret, str) or not api_secret or api_secret != api_secret.strip():
        raise PaymosConfigurationError(
            "api_secret must be a non-empty Paymos API secret (sk_test_* or sk_live_*) "
            "without leading or trailing whitespace."
        )
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise PaymosConfigurationError(
            "api_secret must be a Paymos API secret (sk_test_* or sk_live_*), "
            "never pk_*, rk_*, or whsec_*."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise PaymosConfigurationError(
            "api_secret must be a valid Paymos API secret starting with 'sk_test_' or 'sk_live_' "
            "followed by printable ASCII characters."
        )
    secret_env = match.group(1)
    if secret_env != expected_env:
        raise PaymosConfigurationError(
            f"api_secret environment ({secret_env}) does not match api_key environment ({expected_env})."
        )
    return api_secret


def build_ssl_context() -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ SSLContext using system trust roots."""
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _is_safe_method(method: str) -> bool:
    return method in ("GET", "HEAD", "OPTIONS")


def _should_retry_status(method: str, status: int) -> bool:
    if method == "POST":
        return status == 429
    if _is_safe_method(method):
        return status == 429 or (500 <= status <= 599)
    return False


def _backoff_seconds(base_delay: float, attempt: int, max_delay: float) -> float:
    computed = base_delay * (2 ** max(0, attempt - 1))
    if not math.isfinite(computed) or computed > max_delay:
        return max_delay
    return max(0.0, computed)


def _extract_header_values(headers: Any, target_lower: str) -> list[str]:
    if headers is None:
        return []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        values = get_all(target_lower)
        if values:
            return [str(v) for v in values]
    items_fn = getattr(headers, "items", None)
    if callable(items_fn):
        return [str(v) for k, v in items_fn() if str(k).lower() == target_lower]
    return []


def _validate_content_length_headers(
    headers: Any,
    max_response_bytes: int,
    secrets: Sequence[str],
) -> None:
    values = _extract_header_values(headers, "content-length")
    if not values:
        return
    parsed_lengths: set[int] = set()
    for raw_val in values:
        stripped = raw_val.strip()
        if not _CONTENT_LENGTH_RE.fullmatch(stripped):
            raise PaymosTransportError(
                "Paymos API returned a malformed Content-Length header.",
                error_code="malformed_content_length",
                secrets=secrets,
            )
        significant = stripped.lstrip("0") or "0"
        if len(significant) > 12:
            raise PaymosResponseTooLargeError(max_response_bytes, secrets=secrets)
        parsed_lengths.add(int(significant))
    if len(parsed_lengths) > 1:
        raise PaymosTransportError(
            "Paymos API returned conflicting Content-Length headers.",
            error_code="malformed_content_length",
            secrets=secrets,
        )
    content_length = next(iter(parsed_lengths))
    if content_length > max_response_bytes:
        raise PaymosResponseTooLargeError(max_response_bytes, secrets=secrets)


def _find_underlying_socket(fp: Any) -> Any:
    visited: set[int] = set()
    current = fp
    for _ in range(8):
        if current is None or id(current) in visited:
            return None
        visited.add(id(current))
        if callable(getattr(current, "settimeout", None)):
            return current
        next_obj = None
        for attr in ("_sock", "raw", "fp"):
            candidate = getattr(current, attr, None)
            if candidate is not None and id(candidate) not in visited:
                next_obj = candidate
                break
        current = next_obj
    return None


def _read_bounded_bytes(
    fp: Any,
    headers: Any,
    max_response_bytes: int,
    deadline: float,
    monotonic: Callable[[], float],
    secrets: Sequence[str] = (),
) -> bytes:
    """Stream response body in bounded chunks, enforcing Content-Length, cap, and deadline."""
    _validate_content_length_headers(headers, max_response_bytes, secrets)

    stream = (
        fp.fp
        if isinstance(fp, urllib.error.HTTPError) and getattr(fp, "fp", None) is not None
        else fp
    )
    sock = _find_underlying_socket(stream)
    read1_fn = getattr(stream, "read1", None)
    use_read1 = callable(read1_fn)
    chunks: list[bytes] = []
    total = 0

    while True:
        remaining_time = deadline - monotonic()
        if remaining_time <= 0:
            raise TimeoutError("Paymos API response read deadline exceeded.")
        if sock is not None:
            try:
                sock.settimeout(max(0.001, remaining_time))
            except OSError:
                pass
        remaining_bytes = max_response_bytes - total
        read_size = min(_RESPONSE_CHUNK_SIZE, remaining_bytes + 1)
        if use_read1:
            chunk = read1_fn(read_size)
        else:
            chunk = stream.read(min(read_size, 8192))
        if monotonic() > deadline:
            raise TimeoutError("Paymos API response read deadline exceeded.")
        if not chunk:
            break
        total += len(chunk)
        if total > max_response_bytes:
            raise PaymosResponseTooLargeError(max_response_bytes, secrets=secrets)
        chunks.append(chunk)
    return b"".join(chunks)


def _is_ssl_error(exc: BaseException) -> bool:
    """Return True iff ``exc`` is a direct or wrapped TLS/SSL verification error."""
    if isinstance(exc, ssl.SSLError):
        return True
    if isinstance(exc, urllib.error.URLError):
        return isinstance(getattr(exc, "reason", None), ssl.SSLError)
    return False


def _classify_transport_error(exc: BaseException, secrets: Sequence[str]) -> PaymosTransportError:
    """Map low-level network/TLS/timeout exceptions to fixed safe messages (zero raw exc leak)."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return PaymosTransportError(
            "Request to https://api.paymos.io timed out.",
            error_code="timeout",
            secrets=secrets,
        )
    if isinstance(exc, ssl.SSLError):
        return PaymosTransportError(
            "TLS verification failed while contacting https://api.paymos.io.",
            error_code="tls_error",
            secrets=secrets,
        )
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return PaymosTransportError(
                "Request to https://api.paymos.io timed out.",
                error_code="timeout",
                secrets=secrets,
            )
        if isinstance(reason, ssl.SSLError):
            return PaymosTransportError(
                "TLS verification failed while contacting https://api.paymos.io.",
                error_code="tls_error",
                secrets=secrets,
            )
    return PaymosTransportError(
        "Network transport error while contacting https://api.paymos.io.",
        error_code="transport_error",
        secrets=secrets,
    )


def _validate_cancel_reason(reason: Any) -> str:
    if (
        not isinstance(reason, str)
        or not reason.strip()
        or len(reason.strip()) > 500
        or _CONTROL_OR_LINE_SEP_RE.search(reason)
    ):
        raise PaymosConfigurationError(
            "Cancellation reason must be 1-500 characters without control characters."
        )
    return reason.strip()


def _validate_non_empty_text(value: Any, field_name: str, *, max_len: int = 256) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > max_len
        or _CONTROL_OR_LINE_SEP_RE.search(value)
    ):
        raise PaymosConfigurationError(
            f"{field_name} must be a non-empty string (up to {max_len} chars) without control characters."
        )
    return value.strip()


def _normalize_invoice_product(product: Any) -> dict[str, Any]:
    if not isinstance(product, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    title = product.get("title")
    if (
        not isinstance(title, str)
        or not title.strip()
        or len(title.strip()) > _MAX_PRODUCT_TITLE_LEN
        or _CONTROL_OR_LINE_SEP_RE.search(title)
    ):
        raise PaymosConfigurationError(
            f"Invoice product 'title' must be 1-{_MAX_PRODUCT_TITLE_LEN} characters without control characters."
        )
    quantity = product.get("quantity")
    if (
        isinstance(quantity, bool)
        or not isinstance(quantity, int)
        or not (1 <= quantity <= _MAX_PRODUCT_QUANTITY)
    ):
        raise PaymosConfigurationError(
            f"Invoice product 'quantity' must be an integer between 1 and {_MAX_PRODUCT_QUANTITY}."
        )
    unit_amount = product.get("unit_amount")
    if (
        not isinstance(unit_amount, str)
        or not unit_amount
        or unit_amount != unit_amount.strip()
        or not _NON_NEGATIVE_DECIMAL_RE.fullmatch(unit_amount)
    ):
        raise PaymosConfigurationError(
            "Invoice product 'unit_amount' must be a non-negative decimal string without whitespace."
        )
    normalized: dict[str, Any] = {
        "title": title.strip(),
        "quantity": quantity,
        "unit_amount": unit_amount,
    }
    description = product.get("description")
    if description is not None:
        if (
            not isinstance(description, str)
            or len(description) > _MAX_PRODUCT_DESCRIPTION_LEN
            or _CONTROL_OR_LINE_SEP_RE.search(description)
        ):
            raise PaymosConfigurationError(
                f"Invoice product 'description' must be at most {_MAX_PRODUCT_DESCRIPTION_LEN} "
                "characters without control characters or None."
            )
        normalized["description"] = description
    return normalized


class PaymosClient:
    """Zero-dependency stdlib HTTPS client strictly locked to ``https://api.paymos.io``."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        *,
        base_url: str = API_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        max_retry_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
        clock: Optional[Callable[[], float]] = None,
        monotonic: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        https_handler: Optional[urllib.request.HTTPSHandler] = None,
    ) -> None:
        self.base_url = validate_canonical_base_url(base_url)
        self._base_origin = urlsplit(self.base_url)

        self._api_key: Optional[str] = None
        self._api_secret: Optional[str] = None
        self._key_type: Optional[str] = None
        self._environment: Optional[str] = None

        if api_key is not None or api_secret is not None:
            clean_key, key_type, env = validate_api_key(api_key)
            clean_secret = validate_api_secret(api_secret, env)
            self._api_key = clean_key
            self._api_secret = clean_secret
            self._key_type = key_type
            self._environment = env

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < MIN_TIMEOUT_SECONDS
            or timeout_seconds > MAX_TIMEOUT_SECONDS
        ):
            raise PaymosConfigurationError(
                f"timeout_seconds must be a finite number between "
                f"{MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
            )
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
            or max_response_bytes > MAX_RESPONSE_BYTES
        ):
            raise PaymosConfigurationError(
                f"max_response_bytes must be an integer between 1 and {MAX_RESPONSE_BYTES} (4 MiB)."
            )
        if (
            isinstance(max_retries, bool)
            or not isinstance(max_retries, int)
            or max_retries < 0
            or max_retries > MAX_ALLOWED_RETRIES
        ):
            raise PaymosConfigurationError(
                f"max_retries must be an integer between 0 and {MAX_ALLOWED_RETRIES}."
            )
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError(
                "base_delay_seconds must be a non-negative finite number."
            )
        if (
            isinstance(max_retry_delay_seconds, bool)
            or not isinstance(max_retry_delay_seconds, (int, float))
            or not math.isfinite(max_retry_delay_seconds)
            or max_retry_delay_seconds < 0
        ):
            raise PaymosConfigurationError(
                "max_retry_delay_seconds must be a non-negative finite number."
            )

        self._timeout_seconds = float(timeout_seconds)
        self._max_response_bytes = max_response_bytes
        self._max_retries = max_retries
        self._base_delay_seconds = float(base_delay_seconds)
        self._max_retry_delay_seconds = float(max_retry_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._monotonic: Callable[[], float] = (
            monotonic if monotonic is not None else time.monotonic
        )
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._ssl_context = ssl_context if ssl_context is not None else build_ssl_context()
        transport_handler = (
            https_handler
            if https_handler is not None
            else urllib.request.HTTPSHandler(context=self._ssl_context)
        )
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            NoRedirectHandler(),
            transport_handler,
        )

    def __enter__(self) -> PaymosClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        return None

    @property
    def api_key(self) -> Optional[str]:
        return self._api_key

    @property
    def key_type(self) -> Optional[str]:
        return self._key_type

    @property
    def environment(self) -> Optional[str]:
        return self._environment

    @property
    def is_sandbox(self) -> bool:
        return self._environment == "test"

    @property
    def has_credentials(self) -> bool:
        return self._api_key is not None and self._api_secret is not None

    def _secrets(self) -> tuple[str, ...]:
        items: list[str] = []
        if self._api_secret:
            items.append(self._api_secret)
        if self._api_key:
            items.append(self._api_key)
        return tuple(items)

    def _require_key_type(self, expected: str, operation: str) -> None:
        if not self.has_credentials:
            raise PaymosConfigurationError(
                f"{operation} requires configured Paymos {expected} credentials."
            )
        if self._key_type != expected:
            prefix_hint = "pk_live_*/pk_test_*" if expected == "payment" else "rk_live_*/rk_test_*"
            raise PaymosConfigurationError(
                f"{operation} requires a Paymos {expected} key ({prefix_hint})."
            )

    def _require_sandbox(self, operation: str) -> None:
        if not self.is_sandbox:
            raise PaymosConfigurationError(
                f"{operation} requires Sandbox test credentials (pk_test_* or rk_test_*)."
            )

    def __repr__(self) -> str:
        masked = mask_api_key(self._api_key) if self._api_key else "none"
        return (
            f"PaymosClient(api_key={masked!r}, api_secret='[REDACTED]', "
            f"key_type={self._key_type!r}, environment={self._environment!r}, "
            f"base_url={self.base_url!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Union[Mapping[str, Any], str]] = None,
        payload: Optional[Mapping[str, Any]] = None,
        authenticated: bool = True,
    ) -> Any:
        """Execute a signed (or unauthenticated) HTTPS request against ``https://api.paymos.io``."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError(
                "HTTP method must be a non-empty ASCII alphabetic token."
            )
        upper_method = method.upper()
        secrets = self._secrets()

        if authenticated and not self.has_credentials:
            raise PaymosConfigurationError(
                "Authenticated Paymos API requests require configured API key and secret."
            )

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        try:
            query_str = normalize_raw_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        body_bytes: Optional[bytes] = None
        if payload is not None:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError(
                    "Request payload must be a JSON object mapping or None."
                )
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError):
                raise PaymosConfigurationError(
                    "Request payload could not be serialized to strict JSON.",
                    secrets=secrets,
                ) from None

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_url = urlsplit(url)
        if (
            parsed_url.scheme != "https"
            or parsed_url.scheme != self._base_origin.scheme
            or parsed_url.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError(
                "Constructed request URL diverged from canonical HTTPS origin."
            )

        can_retry_transport = _is_safe_method(upper_method)

        for attempt in range(self._max_retries + 1):
            headers: dict[str, str] = {
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": USER_AGENT,
            }
            if authenticated:
                assert self._api_key is not None and self._api_secret is not None
                timestamp = int(self._clock())
                signed = sign_request_headers(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
                headers["Authorization"] = signed.authorization
                headers[REQUEST_TIMESTAMP_HEADER] = signed.timestamp

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            req = urllib.request.Request(
                url=url,
                data=body_bytes,
                headers=headers,
                method=upper_method,
            )

            deadline = self._monotonic() + self._timeout_seconds
            status_code = 0
            raw_headers_obj: Any = None
            resp_headers: dict[str, str] = {}
            raw_bytes = b""

            try:
                try:
                    connect_timeout = max(0.001, deadline - self._monotonic())
                    with self._opener.open(req, timeout=connect_timeout) as resp:
                        status_code = int(getattr(resp, "status", resp.getcode()))
                        raw_headers_obj = resp.headers
                        resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
                        if 300 <= status_code < 400:
                            raise PaymosRedirectError(status_code, secrets=secrets) from None
                        raw_bytes = _read_bounded_bytes(
                            resp,
                            raw_headers_obj,
                            self._max_response_bytes,
                            deadline,
                            self._monotonic,
                            secrets=secrets,
                        )
                except urllib.error.HTTPError as http_err:
                    status_code = int(http_err.code)
                    raw_headers_obj = http_err.headers
                    resp_headers = (
                        {str(k): str(v) for k, v in http_err.headers.items()}
                        if http_err.headers is not None
                        else {}
                    )
                    try:
                        if 300 <= status_code < 400:
                            raise PaymosRedirectError(status_code, secrets=secrets) from None
                        if (
                            _should_retry_status(upper_method, status_code)
                            and attempt < self._max_retries
                        ):
                            raw_bytes = b""
                        else:
                            raw_bytes = _read_bounded_bytes(
                                http_err,
                                raw_headers_obj,
                                self._max_response_bytes,
                                deadline,
                                self._monotonic,
                                secrets=secrets,
                            )
                    finally:
                        http_err.close()
            except (PaymosResponseTooLargeError, PaymosRedirectError, PaymosTransportError):
                raise
            except (
                urllib.error.URLError,
                OSError,
                TimeoutError,
                http.client.HTTPException,
            ) as exc:
                if (
                    can_retry_transport
                    and not _is_ssl_error(exc)
                    and attempt < self._max_retries
                ):
                    delay = _backoff_seconds(
                        self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                    )
                    if delay > 0:
                        self._sleep(delay)
                    continue
                raise _classify_transport_error(exc, secrets) from None

            if _should_retry_status(upper_method, status_code) and attempt < self._max_retries:
                retry_after = parse_retry_after_seconds(
                    resp_headers,
                    now=self._clock(),
                    max_delay_seconds=self._max_retry_delay_seconds,
                )
                backoff = _backoff_seconds(
                    self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                )
                delay = min(max(backoff, retry_after or 0.0), self._max_retry_delay_seconds)
                if delay > 0:
                    self._sleep(delay)
                continue

            if not (200 <= status_code < 300):
                body_text_err = raw_bytes.decode("utf-8", errors="replace")
                raise PaymosApiError(
                    status_code,
                    body_text_err,
                    resp_headers,
                    secrets=secrets,
                )

            if not raw_bytes:
                return {}

            try:
                body_text_resp = raw_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise PaymosTransportError(
                    "Paymos API returned invalid UTF-8 response body.",
                    error_code="invalid_utf8",
                    secrets=secrets,
                ) from None

            try:
                return json.loads(body_text_resp, parse_constant=reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                raise PaymosTransportError(
                    "Paymos API returned invalid JSON.",
                    error_code="invalid_json",
                    secrets=secrets,
                ) from None

        raise PaymosTransportError(
            "Paymos request exhausted retries.",
            error_code="retries_exhausted",
            secrets=secrets,
        )

    # ------------------------------------------------------------------
    # System & Balances
    # ------------------------------------------------------------------

    def get_time(self, *, authenticated: Optional[bool] = None) -> dict[str, Any]:
        """``GET /v1/time`` — fetch canonical Paymos server Unix timestamp (``{"server_time": int}``)."""
        use_auth = self.has_credentials if authenticated is None else bool(authenticated)
        result = self.request("GET", "/v1/time", authenticated=use_auth)
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/time.",
                error_code="invalid_response",
            )
        server_time = result.get("server_time")
        if (
            isinstance(server_time, bool)
            or not isinstance(server_time, int)
            or server_time <= 0
            or server_time > MAX_PAYMOS_UNIX_TIMESTAMP
        ):
            raise PaymosTransportError(
                "GET /v1/time response missing valid integer server_time.",
                error_code="invalid_response",
            )
        return result

    def get_balances(self) -> list[dict[str, Any]]:
        """``GET /v1/balances`` — retrieve merchant balances as a top-level JSON array (requires ``rk_*``)."""
        self._require_key_type("payout", "GET /v1/balances")
        result = self.request("GET", "/v1/balances")
        if not isinstance(result, list):
            raise PaymosTransportError(
                "GET /v1/balances response must be a top-level JSON array.",
                error_code="invalid_response",
                secrets=self._secrets(),
            )
        validated: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in result:
            if not isinstance(item, dict):
                raise PaymosTransportError(
                    "GET /v1/balances entry must be a JSON object.",
                    error_code="invalid_response",
                    secrets=self._secrets(),
                )
            raw_currency = item.get("currency")
            raw_available = item.get("available")
            if (
                not isinstance(raw_currency, str)
                or not raw_currency.isascii()
                or not _CURRENCY_CODE_RE.fullmatch(raw_currency.strip().upper())
            ):
                raise PaymosTransportError(
                    "GET /v1/balances entry contains invalid currency code.",
                    error_code="invalid_response",
                    secrets=self._secrets(),
                )
            code = raw_currency.strip().upper()
            if code in seen:
                raise PaymosTransportError(
                    "GET /v1/balances returned duplicate currency entries.",
                    error_code="invalid_response",
                    secrets=self._secrets(),
                )
            seen.add(code)
            if not isinstance(raw_available, str) or not _SIGNED_DECIMAL_RE.fullmatch(raw_available):
                raise PaymosTransportError(
                    "GET /v1/balances entry contains invalid available decimal string.",
                    error_code="invalid_response",
                    secrets=self._secrets(),
                )
            validated.append(dict(item))
        return validated

    # ------------------------------------------------------------------
    # Invoices
    # ------------------------------------------------------------------

    def create_invoice(
        self,
        *,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: Optional[str] = None,
        customer_fee_percent: Optional[int] = None,
        client_id: Optional[str] = None,
        products: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> dict[str, Any]:
        """``POST /v1/invoices`` — create a Paymos invoice (requires ``pk_*``)."""
        self._require_key_type("payment", "POST /v1/invoices")
        clean_project = _validate_non_empty_text(project_id, "project_id")
        if not isinstance(currency, str) or not is_supported_currency(currency):
            raise PaymosConfigurationError(
                f"Unsupported currency {currency!r}; expected one of Paymos's 45 ISO 4217 "
                "fiat currencies or 5 supported crypto assets."
            )
        clean_currency = currency.strip().upper()
        try:
            clean_amount = validate_currency_amount(amount, clean_currency)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        clean_order_id = _validate_non_empty_text(
            external_order_id, "external_order_id", max_len=_MAX_EXTERNAL_ORDER_ID_LEN
        )

        payload: dict[str, Any] = {
            "project_id": clean_project,
            "amount": clean_amount,
            "currency": clean_currency,
            "external_order_id": clean_order_id,
        }
        if network is not None:
            if not is_crypto_asset(clean_currency):
                raise PaymosConfigurationError(
                    "network cannot be specified when currency is a fiat currency; "
                    "use one of the 5 supported crypto assets (USDT, USDC, USD1, DAI, or XAUT)."
                )
            if not isinstance(network, str) or not is_deposit_network(network):
                raise PaymosConfigurationError(
                    f"Unsupported deposit network {network!r}; expected one of the 13 Paymos deposit networks."
                )
            payload["network"] = network.strip().upper()
        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or not (0 <= customer_fee_percent <= 100)
            ):
                raise PaymosConfigurationError(
                    "customer_fee_percent must be an integer between 0 and 100."
                )
            payload["customer_fee_percent"] = customer_fee_percent
        if client_id is not None:
            payload["client_id"] = _validate_non_empty_text(
                client_id, "client_id", max_len=_MAX_CLIENT_ID_LEN
            )
        if products is not None:
            if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
                raise PaymosConfigurationError("products must be a sequence of product mappings.")
            if not (1 <= len(products) <= 50):
                raise PaymosConfigurationError("products must contain between 1 and 50 items.")
            payload["products"] = [_normalize_invoice_product(item) for item in products]

        result = self.request("POST", "/v1/invoices", payload=payload)
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/invoices.",
                error_code="invalid_response",
            )
        if result.get("payment_url") is not None:
            try:
                validate_checkout_url(result["payment_url"])
            except ValueError:
                raise PaymosError(
                    "Paymos API returned a payment_url outside the allowlisted Hosted Checkout origins.",
                    error_code="invalid_payment_url",
                    secrets=self._secrets(),
                ) from None
        return result

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """``GET /v1/invoices/{id}`` — retrieve a single invoice (requires ``pk_*``)."""
        self._require_key_type("payment", "GET /v1/invoices/{id}")
        try:
            clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="invoice_id")
        result = self.request("GET", f"/v1/invoices/{seg}")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/invoices/{id}.",
                error_code="invalid_response",
            )
        if result.get("payment_url") is not None:
            try:
                validate_checkout_url(result["payment_url"])
            except ValueError:
                raise PaymosError(
                    "Paymos API returned a payment_url outside the allowlisted Hosted Checkout origins.",
                    error_code="invalid_payment_url",
                    secrets=self._secrets(),
                ) from None
        return result

    def list_invoices(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        status: Optional[Union[str, Sequence[str]]] = None,
        external_order_id: Optional[str] = None,
        project_id: Optional[str] = None,
        created_from: Optional[int] = None,
        created_to: Optional[int] = None,
    ) -> dict[str, Any]:
        """``GET /v1/invoices`` — list invoices with canonical RFC 3986 query parameters."""
        self._require_key_type("payment", "GET /v1/invoices")
        params: dict[str, Any] = {}
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or not (MIN_PAGE_LIMIT <= limit <= MAX_PAGE_LIMIT)
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = _validate_non_empty_text(cursor, "cursor", max_len=512)
        if status is not None:
            statuses = [status] if isinstance(status, str) else list(status) if isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)) else None
            if not statuses:
                raise PaymosConfigurationError("status must be a non-empty invoice status or sequence.")
            for st in statuses:
                if not isinstance(st, str) or not is_invoice_status(st):
                    raise PaymosConfigurationError(f"Unsupported invoice status filter: {st!r}.")
            params["status"] = statuses
        if external_order_id is not None:
            params["external_order_id"] = _validate_non_empty_text(
                external_order_id, "external_order_id"
            )
        if project_id is not None:
            params["project_id"] = _validate_non_empty_text(project_id, "project_id")
        for name, val in (("created_from", created_from), ("created_to", created_to)):
            if val is not None:
                if (
                    isinstance(val, bool)
                    or not isinstance(val, int)
                    or not (0 <= val <= MAX_PAYMOS_UNIX_TIMESTAMP)
                ):
                    raise PaymosConfigurationError(
                        f"{name} must be an integer Unix timestamp between 0 and {MAX_PAYMOS_UNIX_TIMESTAMP}."
                    )
                params[name] = val

        result = self.request("GET", "/v1/invoices", query=build_canonical_query(params))
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/invoices.",
                error_code="invalid_response",
            )
        return result

    def cancel_invoice(self, invoice_id: str, *, reason: str) -> dict[str, Any]:
        """``POST /v1/invoices/{id}/cancel`` — cancel an open invoice with ``{"reason": ...}`` (1..500 chars)."""
        self._require_key_type("payment", "POST /v1/invoices/{id}/cancel")
        try:
            clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        clean_reason = _validate_cancel_reason(reason)
        seg = encode_path_segment(clean_id, field_name="invoice_id")
        result = self.request(
            "POST",
            f"/v1/invoices/{seg}/cancel",
            payload={"reason": clean_reason},
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/invoices/{id}/cancel.",
                error_code="invalid_response",
            )
        if result.get("payment_url") is not None:
            try:
                validate_checkout_url(result["payment_url"])
            except ValueError:
                raise PaymosError(
                    "Paymos API returned a payment_url outside the allowlisted Hosted Checkout origins.",
                    error_code="invalid_payment_url",
                    secrets=self._secrets(),
                ) from None
        return result

    def confirm_invoice_payment(
        self,
        invoice_id: str,
        *,
        currency: str,
        network: str,
    ) -> dict[str, Any]:
        """``POST /v1/invoices/{id}/confirm-payment`` — select asset & network (``{"currency", "network"}``)."""
        self._require_key_type("payment", "POST /v1/invoices/{id}/confirm-payment")
        try:
            clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if not isinstance(currency, str) or not is_crypto_asset(currency):
            raise PaymosConfigurationError(
                f"Unsupported crypto asset {currency!r}; expected one of USDT, USDC, USD1, DAI, or XAUT."
            )
        if not isinstance(network, str) or not is_deposit_network(network):
            raise PaymosConfigurationError(
                f"Unsupported deposit network {network!r}; expected one of the 13 Paymos deposit networks."
            )
        seg = encode_path_segment(clean_id, field_name="invoice_id")
        result = self.request(
            "POST",
            f"/v1/invoices/{seg}/confirm-payment",
            payload={
                "currency": currency.strip().upper(),
                "network": network.strip().upper(),
            },
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/invoices/{id}/confirm-payment.",
                error_code="invalid_response",
            )
        if result.get("payment_url") is not None:
            try:
                validate_checkout_url(result["payment_url"])
            except ValueError:
                raise PaymosError(
                    "Paymos API returned a payment_url outside the allowlisted Hosted Checkout origins.",
                    error_code="invalid_payment_url",
                    secrets=self._secrets(),
                ) from None
        return result

    # ------------------------------------------------------------------
    # Withdrawals (Payout key rk_*)
    # ------------------------------------------------------------------

    def create_withdrawal(
        self,
        *,
        currency: str,
        network: str,
        amount: str,
        destination_address: str,
        client_request_id: Optional[str] = None,
        memo: Optional[str] = None,
    ) -> dict[str, Any]:
        """``POST /v1/withdrawals`` — create a payout withdrawal (requires ``rk_*``; 11 withdrawal networks)."""
        self._require_key_type("payout", "POST /v1/withdrawals")
        if not isinstance(currency, str) or not is_crypto_asset(currency):
            raise PaymosConfigurationError(
                f"Unsupported crypto asset {currency!r}; expected USDT, USDC, USD1, DAI, or XAUT."
            )
        if not isinstance(network, str) or not is_withdrawal_network(network):
            raise PaymosConfigurationError(
                f"Unsupported withdrawal network {network!r}; NEAR and SUI are deposit-only."
            )
        clean_currency = currency.strip().upper()
        try:
            clean_amount = validate_currency_amount(amount, clean_currency)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        clean_address = _validate_non_empty_text(destination_address, "destination_address")

        payload: dict[str, Any] = {
            "currency": clean_currency,
            "network": network.strip().upper(),
            "amount": clean_amount,
            "destination_address": clean_address,
        }
        if client_request_id is not None:
            payload["client_request_id"] = _validate_non_empty_text(
                client_request_id, "client_request_id"
            )
        if memo is not None:
            payload["memo"] = _validate_non_empty_text(memo, "memo")

        result = self.request("POST", "/v1/withdrawals", payload=payload)
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/withdrawals.",
                error_code="invalid_response",
            )
        return result

    def get_withdrawal(self, withdrawal_id: str) -> dict[str, Any]:
        """``GET /v1/withdrawals/{id}`` — retrieve a withdrawal (requires ``rk_*``)."""
        self._require_key_type("payout", "GET /v1/withdrawals/{id}")
        try:
            clean_id = validate_resource_id(withdrawal_id, field_name="withdrawal_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="withdrawal_id")
        result = self.request("GET", f"/v1/withdrawals/{seg}")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/withdrawals/{id}.",
                error_code="invalid_response",
            )
        return result

    def list_withdrawals(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        status: Optional[str] = None,
    ) -> dict[str, Any]:
        """``GET /v1/withdrawals`` — list withdrawals (requires ``rk_*``)."""
        self._require_key_type("payout", "GET /v1/withdrawals")
        params: dict[str, Any] = {}
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or not (MIN_PAGE_LIMIT <= limit <= MAX_PAGE_LIMIT)
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = _validate_non_empty_text(cursor, "cursor", max_len=512)
        if status is not None:
            params["status"] = _validate_non_empty_text(status, "status", max_len=64)
        result = self.request("GET", "/v1/withdrawals", query=build_canonical_query(params))
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/withdrawals.",
                error_code="invalid_response",
            )
        return result

    def cancel_withdrawal(self, withdrawal_id: str, *, reason: str) -> dict[str, Any]:
        """``POST /v1/withdrawals/{id}/cancel`` — cancel a withdrawal with ``{"reason": ...}`` (1..500 chars)."""
        self._require_key_type("payout", "POST /v1/withdrawals/{id}/cancel")
        try:
            clean_id = validate_resource_id(withdrawal_id, field_name="withdrawal_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        clean_reason = _validate_cancel_reason(reason)
        seg = encode_path_segment(clean_id, field_name="withdrawal_id")
        result = self.request(
            "POST",
            f"/v1/withdrawals/{seg}/cancel",
            payload={"reason": clean_reason},
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/withdrawals/{id}/cancel.",
                error_code="invalid_response",
            )
        return result

    # ------------------------------------------------------------------
    # Refunds & Payment Channels (Payment key pk_*)
    # ------------------------------------------------------------------

    def create_refund(
        self,
        *,
        invoice_id: str,
        mode: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """``POST /v1/refunds`` — create a server-calculated refund (``full`` or ``overpayment``)."""
        self._require_key_type("payment", "POST /v1/refunds")
        try:
            clean_inv = validate_resource_id(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if not isinstance(mode, str) or mode not in REFUND_MODES:
            raise PaymosConfigurationError("Refund mode must be 'full' or 'overpayment'.")
        clean_order = _validate_non_empty_text(external_order_id, "external_order_id")

        result = self.request(
            "POST",
            "/v1/refunds",
            payload={
                "invoice_id": clean_inv,
                "mode": mode,
                "external_order_id": clean_order,
            },
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/refunds.",
                error_code="invalid_response",
            )
        return result

    def get_refund(self, refund_id: str) -> dict[str, Any]:
        """``GET /v1/refunds/{id}`` — retrieve a refund by withdrawal ID (requires ``pk_*``)."""
        self._require_key_type("payment", "GET /v1/refunds/{id}")
        try:
            clean_id = validate_resource_id(refund_id, field_name="refund_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="refund_id")
        result = self.request("GET", f"/v1/refunds/{seg}")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/refunds/{id}.",
                error_code="invalid_response",
            )
        return result

    def list_refunds(
        self,
        *,
        invoice_id: Optional[str] = None,
        status: Optional[str] = None,
        created_from: Optional[str] = None,
        created_to: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> dict[str, Any]:
        """``GET /v1/refunds`` — list refunds (requires ``pk_*``)."""
        self._require_key_type("payment", "GET /v1/refunds")
        params: dict[str, Any] = {}
        if invoice_id is not None:
            params["invoice_id"] = _validate_non_empty_text(invoice_id, "invoice_id")
        if status is not None:
            params["status"] = _validate_non_empty_text(status, "status", max_len=64)
        if created_from is not None:
            params["created_from"] = _validate_non_empty_text(created_from, "created_from", max_len=64)
        if created_to is not None:
            params["created_to"] = _validate_non_empty_text(created_to, "created_to", max_len=64)
        if cursor is not None:
            params["cursor"] = _validate_non_empty_text(cursor, "cursor", max_len=512)
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or not (MIN_PAGE_LIMIT <= limit <= MAX_PAGE_LIMIT)
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        result = self.request("GET", "/v1/refunds", query=build_canonical_query(params))
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/refunds.",
                error_code="invalid_response",
            )
        return result

    def create_payment_channel(
        self,
        *,
        project_id: str,
        currency: str,
        network: str,
        external_id: str,
    ) -> dict[str, Any]:
        """``POST /v1/payment-channels`` — create a static deposit payment channel (requires ``pk_*``)."""
        self._require_key_type("payment", "POST /v1/payment-channels")
        clean_project = _validate_non_empty_text(project_id, "project_id")
        if not isinstance(currency, str) or not is_crypto_asset(currency):
            raise PaymosConfigurationError(
                f"Unsupported crypto asset {currency!r}; expected USDT, USDC, USD1, DAI, or XAUT."
            )
        if not isinstance(network, str) or not is_deposit_network(network):
            raise PaymosConfigurationError(
                f"Unsupported deposit network {network!r}; expected one of the 13 Paymos deposit networks."
            )
        clean_ext = _validate_non_empty_text(external_id, "external_id")
        result = self.request(
            "POST",
            "/v1/payment-channels",
            payload={
                "project_id": clean_project,
                "currency": currency.strip().upper(),
                "network": network.strip().upper(),
                "external_id": clean_ext,
            },
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/payment-channels.",
                error_code="invalid_response",
            )
        return result

    def get_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """``GET /v1/payment-channels/{id}`` — retrieve a payment channel."""
        self._require_key_type("payment", "GET /v1/payment-channels/{id}")
        try:
            clean_id = validate_resource_id(channel_id, field_name="channel_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="channel_id")
        result = self.request("GET", f"/v1/payment-channels/{seg}")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/payment-channels/{id}.",
                error_code="invalid_response",
            )
        return result

    def list_payment_channels(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """``GET /v1/payment-channels`` — list payment channels."""
        self._require_key_type("payment", "GET /v1/payment-channels")
        params: dict[str, Any] = {}
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or not (MIN_PAGE_LIMIT <= limit <= MAX_PAGE_LIMIT)
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = _validate_non_empty_text(cursor, "cursor", max_len=512)
        if project_id is not None:
            params["project_id"] = _validate_non_empty_text(project_id, "project_id")
        result = self.request("GET", "/v1/payment-channels", query=build_canonical_query(params))
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/payment-channels.",
                error_code="invalid_response",
            )
        return result

    def block_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """``POST /v1/payment-channels/{id}/block`` — block a payment channel."""
        self._require_key_type("payment", "POST /v1/payment-channels/{id}/block")
        try:
            clean_id = validate_resource_id(channel_id, field_name="channel_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="channel_id")
        result = self.request("POST", f"/v1/payment-channels/{seg}/block")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/payment-channels/{id}/block.",
                error_code="invalid_response",
            )
        return result

    def unblock_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """``POST /v1/payment-channels/{id}/unblock`` — unblock a payment channel."""
        self._require_key_type("payment", "POST /v1/payment-channels/{id}/unblock")
        try:
            clean_id = validate_resource_id(channel_id, field_name="channel_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="channel_id")
        result = self.request("POST", f"/v1/payment-channels/{seg}/unblock")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from POST /v1/payment-channels/{id}/unblock.",
                error_code="invalid_response",
            )
        return result

    def list_payment_channel_deposits(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> dict[str, Any]:
        """``GET /v1/payment-channel-deposits`` — list payment channel deposits."""
        self._require_key_type("payment", "GET /v1/payment-channel-deposits")
        params: dict[str, Any] = {}
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or not (MIN_PAGE_LIMIT <= limit <= MAX_PAGE_LIMIT)
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = _validate_non_empty_text(cursor, "cursor", max_len=512)
        result = self.request(
            "GET", "/v1/payment-channel-deposits", query=build_canonical_query(params)
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/payment-channel-deposits.",
                error_code="invalid_response",
            )
        return result

    def get_payment_channel_deposit(self, deposit_id: str) -> dict[str, Any]:
        """``GET /v1/payment-channel-deposits/{id}`` — retrieve a single payment channel deposit."""
        self._require_key_type("payment", "GET /v1/payment-channel-deposits/{id}")
        try:
            clean_id = validate_resource_id(deposit_id, field_name="deposit_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="deposit_id")
        result = self.request("GET", f"/v1/payment-channel-deposits/{seg}")
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from GET /v1/payment-channel-deposits/{id}.",
                error_code="invalid_response",
            )
        return result

    # ------------------------------------------------------------------
    # Sandbox Simulation (test keys only, SAME https://api.paymos.io host)
    # ------------------------------------------------------------------

    def simulate_invoice_payment(
        self,
        invoice_id: str,
        *,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """``POST /v1/sandbox/invoices/{id}/simulate-payment`` (Sandbox ``pk_test_*`` only)."""
        self._require_key_type("payment", "POST /v1/sandbox/invoices/{id}/simulate-payment")
        self._require_sandbox("POST /v1/sandbox/invoices/{id}/simulate-payment")
        try:
            clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="invoice_id")
        result = self.request(
            "POST",
            f"/v1/sandbox/invoices/{seg}/simulate-payment",
            payload=payload,
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from sandbox invoice simulation.",
                error_code="invalid_response",
            )
        return result

    def simulate_refund(self, refund_id: str, *, status: str) -> dict[str, Any]:
        """``POST /v1/sandbox/refunds/{id}/simulate`` (Sandbox ``pk_test_*`` only)."""
        self._require_key_type("payment", "POST /v1/sandbox/refunds/{id}/simulate")
        self._require_sandbox("POST /v1/sandbox/refunds/{id}/simulate")
        try:
            clean_id = validate_resource_id(refund_id, field_name="refund_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if not isinstance(status, str) or status not in SANDBOX_REFUND_STATUSES:
            raise PaymosConfigurationError(
                "Sandbox refund simulation status must be 'completed', 'failed', or 'cancelled'."
            )
        seg = encode_path_segment(clean_id, field_name="refund_id")
        result = self.request(
            "POST",
            f"/v1/sandbox/refunds/{seg}/simulate",
            payload={"status": status},
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from sandbox refund simulation.",
                error_code="invalid_response",
            )
        return result

    def simulate_withdrawal_completion(
        self,
        withdrawal_id: str,
        *,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """``POST /v1/sandbox/withdrawals/{id}/simulate-completion`` (Sandbox ``rk_test_*`` only)."""
        self._require_key_type("payout", "POST /v1/sandbox/withdrawals/{id}/simulate-completion")
        self._require_sandbox("POST /v1/sandbox/withdrawals/{id}/simulate-completion")
        try:
            clean_id = validate_resource_id(withdrawal_id, field_name="withdrawal_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        seg = encode_path_segment(clean_id, field_name="withdrawal_id")
        result = self.request(
            "POST",
            f"/v1/sandbox/withdrawals/{seg}/simulate-completion",
            payload=payload,
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from sandbox withdrawal simulation.",
                error_code="invalid_response",
            )
        return result

    def simulate_payment_channel_deposit(
        self,
        channel_id: str,
        *,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """``POST /v1/sandbox/payment-channels/{id}/simulate-deposit`` (Sandbox ``pk_test_*`` only)."""
        self._require_key_type(
            "payment", "POST /v1/sandbox/payment-channels/{id}/simulate-deposit"
        )
        self._require_sandbox("POST /v1/sandbox/payment-channels/{id}/simulate-deposit")
        try:
            clean_id = validate_resource_id(channel_id, field_name="channel_id")
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None

        normalized_payload: Optional[dict[str, Any]] = None
        if payload is not None:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError(
                    "Sandbox payment channel deposit payload must be a JSON object mapping."
                )
            raw_currency = payload.get("currency")
            raw_network = payload.get("network")
            raw_amount = payload.get("amount")
            if not isinstance(raw_currency, str) or not is_crypto_asset(raw_currency):
                raise PaymosConfigurationError(
                    "Sandbox deposit payload 'currency' must be USDT, USDC, USD1, DAI, or XAUT."
                )
            if not isinstance(raw_network, str) or not is_deposit_network(raw_network):
                raise PaymosConfigurationError(
                    "Sandbox deposit payload 'network' must be one of the 13 Paymos deposit networks."
                )
            clean_currency = raw_currency.strip().upper()
            try:
                clean_amount = validate_currency_amount(raw_amount, clean_currency)
            except ValueError as exc:
                raise PaymosConfigurationError(str(exc)) from None

            normalized_payload = {
                "amount": clean_amount,
                "currency": clean_currency,
                "network": raw_network.strip().upper(),
            }
            if "stage" in payload and payload["stage"] is not None:
                stage = payload["stage"]
                if not isinstance(stage, str) or stage not in _SANDBOX_DEPOSIT_STAGES:
                    raise PaymosConfigurationError(
                        "Sandbox deposit payload 'stage' must be 'confirming', 'reorged', or 'confirmed'."
                    )
                normalized_payload["stage"] = stage

        seg = encode_path_segment(clean_id, field_name="channel_id")
        result = self.request(
            "POST",
            f"/v1/sandbox/payment-channels/{seg}/simulate-deposit",
            payload=normalized_payload,
        )
        if not isinstance(result, dict):
            raise PaymosTransportError(
                "Unexpected response format from sandbox payment channel deposit simulation.",
                error_code="invalid_response",
            )
        return result

    # ------------------------------------------------------------------
    # Cursor pagination helper (contract.json: default_max_pages=100, reject repeated cursor)
    # ------------------------------------------------------------------

    def paginate(
        self,
        fetch_page: Callable[[Optional[str]], Mapping[str, Any]],
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> Iterator[Mapping[str, Any]]:
        """Yield cursor-paginated pages while rejecting repeated ``next_cursor`` loops."""
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
            raise PaymosConfigurationError("max_pages must be a positive integer.")
        cursor: Optional[str] = None
        seen_cursors: set[str] = set()
        for _ in range(max_pages):
            page = fetch_page(cursor)
            if not isinstance(page, Mapping):
                raise PaymosTransportError(
                    "Paginated response page must be a JSON object.",
                    error_code="invalid_response",
                )
            next_cursor = page.get("next_cursor")
            if next_cursor is not None and next_cursor != "":
                if not isinstance(next_cursor, str):
                    raise PaymosTransportError(
                        "Paginated response returned a non-string next_cursor.",
                        error_code="invalid_response",
                    )
                if next_cursor in seen_cursors:
                    raise PaymosTransportError(
                        "Paginated response repeated an already-seen next_cursor.",
                        error_code="repeated_cursor",
                    )
                seen_cursors.add(next_cursor)
            yield page
            if not next_cursor:
                break
            cursor = next_cursor
