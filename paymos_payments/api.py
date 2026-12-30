# SPDX-License-Identifier: MIT
"""Frappe whitelisted API endpoints for Paymos Crypto Payments.

Endpoints:
- ``handle_webhook()`` (public ``allow_guest=True``, ``POST`` only):
  Reads exact raw request bytes with a bounded ``1 MiB`` cap (preferring
  ``_cached_data`` or chunked ``request.stream.read(65536)`` before falling
  back to ``request.get_data(cache=False, as_text=False)``), validates RFC 9112
  framing headers, verifies ``X-Webhook-Signature`` fail-closed (with dual-secret
  rotation via ``webhook_secret`` + ``previous_webhook_secret``), checks the
  ``Paymos Settings.enabled`` kill-switch AFTER signature verification (zero
  config oracle), deduplicates atomically via ``Paymos Webhook Event`` (releasing
  the claim on downstream hook exception), emits Frappe hook
  ``paymos_webhook_received``, and returns strict RFC 9457 ``ProblemDetails`` on
  every error with zero traceback or exception leakage.
- Admin-only helpers (``frappe.only_for("System Manager")``):
  - ``test_connection()`` (works even while ``enabled == 0`` for pre-enable checks)
  - ``create_payment_invoice(...)``
  - ``get_payment_invoice(...)``
  - ``cancel_payment_invoice(...)``
  - ``confirm_invoice_payment(...)``
  - ``get_merchant_balances()``
  - ``cancel_payout_withdrawal(...)``
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Optional, TypeVar

from paymos_payments.paymos.catalog import (
    API_BASE_URL,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_BODY_BYTES,
    is_crypto_asset,
    is_deposit_network,
    is_supported_currency,
    validate_checkout_url,
    validate_currency_amount,
    validate_resource_id,
)
from paymos_payments.paymos.client import PaymosClient
from paymos_payments.paymos.problem import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTransportError,
    build_problem_details,
    forbidden_problem,
    internal_error_problem,
    invalid_request_body_problem,
    method_not_allowed_problem,
    payload_too_large_problem,
    validation_problem,
)
from paymos_payments.paymos.redact import mask_api_key
from paymos_payments.paymos.webhook import (
    EventDeduplicationStore,
    EventDeduplicator,
    WebhookProcessor,
    strict_json_loads,
    validate_framing_headers,
)
from paymos_payments.paymos_payments.doctype.paymos_settings.paymos_settings import (
    _read_password_only,
)
from paymos_payments.paymos_payments.doctype.paymos_webhook_event.paymos_webhook_event import (
    FrappeWebhookEventStore,
)

try:
    import frappe  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised in standalone mode
    frappe = None

try:
    from werkzeug.wrappers import Response as WerkzeugResponse  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised in standalone mode
    WerkzeugResponse = None

logger = logging.getLogger(__name__)
_F = TypeVar("_F", bound=Callable[..., Any])
_STREAM_READ_CHUNK_SIZE = 65_536

_STANDALONE_DEDUPLICATOR = EventDeduplicator()
_DEFAULT_WEBHOOK_PROCESSOR = WebhookProcessor(
    max_body_bytes=MAX_WEBHOOK_BODY_BYTES,
    store=_STANDALONE_DEDUPLICATOR,
)


class _IntegrationDisabledError(Exception):
    """Internal signal that ``Paymos Settings.enabled`` is off."""


@dataclass(frozen=True)
class StandaloneHttpResponse:
    """Werkzeug-compatible fallback HTTP response when Werkzeug is not installed."""

    data: bytes
    status_code: int
    headers: dict[str, str]

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "")

    @property
    def mimetype(self) -> str:
        return self.content_type.split(";", 1)[0].strip()

    def get_data(self, as_text: bool = False) -> Any:
        if as_text:
            return self.data.decode("utf-8")
        return self.data

    def get_json(self) -> Any:
        return json.loads(self.data.decode("utf-8"))


def _frappe_whitelist(
    *,
    allow_guest: bool = False,
    methods: Sequence[str] = ("POST",),
) -> Callable[[_F], _F]:
    """Apply ``frappe.whitelist`` when Frappe is installed; preserve metadata standalone."""
    method_list = list(methods)

    def _decorator(func: _F) -> _F:
        if frappe is not None and callable(getattr(frappe, "whitelist", None)):
            wrapped = frappe.whitelist(allow_guest=allow_guest, methods=method_list)(func)
        else:
            wrapped = func
        setattr(wrapped, "whitelisted", True)
        setattr(wrapped, "allow_guest", allow_guest)
        setattr(wrapped, "allowed_http_methods", tuple(method_list))
        return wrapped  # type: ignore[return-value]

    return _decorator


def _build_http_response(
    body_json: str,
    status: int,
    headers: Mapping[str, str],
) -> Any:
    """Return a Werkzeug ``Response`` inside Frappe or ``StandaloneHttpResponse`` standalone."""
    header_dict = dict(headers)
    if WerkzeugResponse is not None:
        return WerkzeugResponse(
            response=body_json,
            status=int(status),
            headers=header_dict,
        )
    return StandaloneHttpResponse(
        data=body_json.encode("utf-8"),
        status_code=int(status),
        headers=header_dict,
    )


def _problem_response(
    status: int,
    code: str,
    detail: str,
    *,
    field: Optional[str] = None,
    extra_headers: Optional[Mapping[str, str]] = None,
) -> Any:
    body, code_num, hdrs = build_problem_details(
        status, code, detail, field=field
    ).to_http_response(extra_headers=extra_headers)
    return _build_http_response(body, code_num, hdrs)


def _require_frappe() -> Any:
    if frappe is None:
        raise RuntimeError("Frappe runtime is not available.")
    return frappe


def _require_system_manager() -> Any:
    """Fail-closed RBAC check enforcing Frappe ``System Manager`` role."""
    frappe_mod = _require_frappe()
    only_for = getattr(frappe_mod, "only_for", None)
    if not callable(only_for):
        raise PermissionError("System Manager permission check is unavailable.")
    only_for("System Manager")
    return frappe_mod


def _get_settings_doc(frappe_mod: Any) -> Any:
    if callable(getattr(frappe_mod, "get_single", None)):
        return frappe_mod.get_single("Paymos Settings")
    if callable(getattr(frappe_mod, "get_doc", None)):
        return frappe_mod.get_doc("Paymos Settings")
    raise PaymosConfigurationError("Unable to load Paymos Settings.")


def _require_integration_enabled(settings: Any) -> None:
    if not bool(getattr(settings, "enabled", 0)):
        raise _IntegrationDisabledError()


def _extract_webhook_secrets_from_settings(settings: Any) -> tuple[str, ...]:
    """Read primary & rotation webhook secrets strictly via ``get_password()``."""
    if settings is None:
        return ()
    helper = getattr(settings, "get_webhook_secrets", None)
    if callable(helper):
        vals = helper()
        if isinstance(vals, (list, tuple)):
            return tuple(v for v in vals if isinstance(v, str) and v)
    secrets: list[str] = []
    for field_name in ("webhook_secret", "previous_webhook_secret"):
        val = _read_password_only(settings, field_name)
        if val and val not in secrets:
            secrets.append(val)
    return tuple(secrets)


def _resolve_expected_is_test_from_settings(settings: Any) -> Optional[bool]:
    """Resolve ``expected_is_test`` from configured ``Paymos Settings.api_key`` prefix."""
    if settings is None:
        return None
    api_key = getattr(settings, "api_key", None)
    if isinstance(api_key, str):
        stripped = api_key.strip()
        if stripped.startswith("pk_live_"):
            return False
        if stripped.startswith("pk_test_"):
            return True
    return None


def _build_client_from_settings(
    settings: Any,
    *,
    key_role: str = "payment",
    allow_unauthenticated: bool = False,
) -> PaymosClient:
    """Build a ``PaymosClient`` reading secrets exclusively via ``settings.get_password()``."""
    timeout_raw = getattr(settings, "request_timeout_seconds", 20.0)
    try:
        timeout = float(timeout_raw) if timeout_raw not in (None, "") else 20.0
    except (TypeError, ValueError):
        timeout = 20.0

    if key_role == "payout":
        api_key = getattr(settings, "payout_api_key", None) or None
        api_secret = _read_password_only(settings, "payout_api_secret")
    else:
        api_key = getattr(settings, "api_key", None) or None
        api_secret = _read_password_only(settings, "api_secret")

    if not api_key or not api_secret:
        if allow_unauthenticated:
            return PaymosClient(timeout_seconds=timeout)
        role_label = "Payout" if key_role == "payout" else "Payment"
        raise PaymosConfigurationError(
            f"Paymos {role_label} API Key and Secret must be configured in Paymos Settings."
        )

    client = PaymosClient(api_key=api_key, api_secret=api_secret, timeout_seconds=timeout)
    if client.key_type != key_role:
        raise PaymosConfigurationError(
            f"Configured API key does not match required {key_role} role."
        )
    return client


def _emit_frappe_webhook_hooks(frappe_mod: Any, event: dict[str, Any]) -> None:
    """Dispatch verified Paymos webhook event to all ``paymos_webhook_received`` hooks."""
    get_hooks = getattr(frappe_mod, "get_hooks", None)
    get_attr = getattr(frappe_mod, "get_attr", None)
    if not callable(get_hooks) or not callable(get_attr):
        return
    hook_paths = get_hooks("paymos_webhook_received") or ()
    for method_path in hook_paths:
        if not isinstance(method_path, str) or not method_path.strip():
            continue
        handler = get_attr(method_path)
        if callable(handler):
            handler(event)


def _safe_log_webhook_error(frappe_mod: Any, title: str, event_type: str, exc_type: str) -> None:
    log_error = getattr(frappe_mod, "log_error", None)
    if callable(log_error):
        try:
            log_error(
                title=title,
                message=f"Paymos webhook handler error ({exc_type}) while processing {event_type}.",
            )
        except Exception:
            pass


def _is_too_large_exception(exc: BaseException) -> bool:
    return "too large" in type(exc).__name__.lower() or getattr(exc, "code", None) == 413


def _read_bounded_request_bytes(
    request: Any, max_body_bytes: int
) -> tuple[Optional[bytes], Optional[Any]]:
    """Read exact raw request bytes strictly bounded to ``max_body_bytes``.

    Resolution order:
    1. Reject immediately if ``request.content_length > max_body_bytes``.
    2. Use ``request._cached_data`` directly when already buffered by Werkzeug/Frappe.
    3. Stream ``request.stream.read(65536)`` in bounded chunks up to ``max_body_bytes + 1``,
       aborting with HTTP ``413`` as soon as ``total > max_body_bytes``.
    4. Fall back to ``request.get_data(cache=False, as_text=False)`` only if neither
       ``_cached_data`` nor ``stream`` is available.
    """
    raw_cl = getattr(request, "content_length", None)
    if isinstance(raw_cl, int) and not isinstance(raw_cl, bool) and raw_cl > max_body_bytes:
        body, status, hdrs = payload_too_large_problem().to_http_response()
        return None, _build_http_response(body, status, hdrs)

    cached = getattr(request, "_cached_data", None)
    if isinstance(cached, (bytes, bytearray, memoryview)):
        data = bytes(cached)
        if len(data) > max_body_bytes:
            body, status, hdrs = payload_too_large_problem().to_http_response()
            return None, _build_http_response(body, status, hdrs)
        return data, None

    stream = getattr(request, "stream", None)
    read_fn = getattr(stream, "read", None) if stream is not None else None
    if callable(read_fn):
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                remaining = max_body_bytes - total
                to_read = min(_STREAM_READ_CHUNK_SIZE, remaining + 1)
                chunk = read_fn(to_read)
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    body, status, hdrs = invalid_request_body_problem().to_http_response()
                    return None, _build_http_response(body, status, hdrs)
                chunk_bytes = bytes(chunk)
                total += len(chunk_bytes)
                if total > max_body_bytes:
                    body, status, hdrs = payload_too_large_problem().to_http_response()
                    return None, _build_http_response(body, status, hdrs)
                chunks.append(chunk_bytes)
        except Exception as exc:
            if _is_too_large_exception(exc):
                body, status, hdrs = payload_too_large_problem().to_http_response()
                return None, _build_http_response(body, status, hdrs)
            body, status, hdrs = invalid_request_body_problem().to_http_response()
            return None, _build_http_response(body, status, hdrs)
        return b"".join(chunks), None

    get_data = getattr(request, "get_data", None)
    if not callable(get_data):
        body, status, hdrs = invalid_request_body_problem().to_http_response()
        return None, _build_http_response(body, status, hdrs)

    try:
        raw_bytes = get_data(cache=False, as_text=False)
    except Exception as exc:
        if _is_too_large_exception(exc):
            body, status, hdrs = payload_too_large_problem().to_http_response()
            return None, _build_http_response(body, status, hdrs)
        body, status, hdrs = invalid_request_body_problem().to_http_response()
        return None, _build_http_response(body, status, hdrs)

    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        body, status, hdrs = invalid_request_body_problem().to_http_response()
        return None, _build_http_response(body, status, hdrs)

    data = bytes(raw_bytes)
    if len(data) > max_body_bytes:
        body, status, hdrs = payload_too_large_problem().to_http_response()
        return None, _build_http_response(body, status, hdrs)

    return data, None


def process_webhook_request(
    *,
    method: str,
    headers: Any,
    raw_body: Optional[bytes],
    secrets: Optional[Sequence[str]],
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    expected_project_id: Optional[str] = None,
    require_project_id: bool = False,
    expected_is_test: Optional[bool] = None,
    enabled: bool = True,
    store: Optional[EventDeduplicationStore] = None,
    on_event: Optional[Callable[[dict[str, Any]], None]] = None,
    now_seconds: Optional[int] = None,
    max_body_bytes: int = MAX_WEBHOOK_BODY_BYTES,
) -> Any:
    """Standalone-callable webhook processor reusing the module-level processor."""
    processor = (
        _DEFAULT_WEBHOOK_PROCESSOR
        if max_body_bytes == MAX_WEBHOOK_BODY_BYTES
        else WebhookProcessor(
            max_body_bytes=max_body_bytes,
            store=store if store is not None else _STANDALONE_DEDUPLICATOR,
        )
    )
    body_json, status, resp_headers = processor.process_http_request(
        method=method,
        headers=headers,
        raw_body=raw_body,
        secrets=list(secrets) if secrets else None,
        tolerance_seconds=tolerance_seconds,
        expected_project_id=expected_project_id,
        require_project_id=require_project_id,
        expected_is_test=expected_is_test,
        enabled=enabled,
        store=store if store is not None else _STANDALONE_DEDUPLICATOR,
        on_event=on_event,
        now_seconds=now_seconds,
    )
    return _build_http_response(body_json, status, resp_headers)


@_frappe_whitelist(allow_guest=True, methods=["POST"])
def handle_webhook() -> Any:
    """Public Frappe webhook endpoint (``POST /api/method/paymos_payments.api.handle_webhook``).

    Verifies ``X-Webhook-Signature`` fail-closed over exact raw UTF-8 request bytes,
    checks ``Paymos Settings.enabled`` only after signature verification, deduplicates
    atomically by ``event_id`` (releasing lock on downstream hook failure), emits Frappe
    hook ``paymos_webhook_received``, and returns strict RFC 9457 ``ProblemDetails`` on
    every error without leaking tracebacks or secrets.
    """
    try:
        if frappe is None or getattr(frappe, "request", None) is None:
            body, status, hdrs = invalid_request_body_problem(
                "Webhook HTTP request context is not available."
            ).to_http_response()
            return _build_http_response(body, status, hdrs)

        req = frappe.request
        method = str(getattr(req, "method", "") or "")
        if method.upper() != "POST":
            body, status, hdrs = method_not_allowed_problem().to_http_response(
                extra_headers={"Allow": "POST"}
            )
            return _build_http_response(body, status, hdrs)

        req_headers = getattr(req, "headers", None) or {}
        framing_err = validate_framing_headers(
            req_headers, max_body_bytes=MAX_WEBHOOK_BODY_BYTES
        )
        if framing_err is not None:
            return _build_http_response(*framing_err)

        raw_bytes, read_err = _read_bounded_request_bytes(req, MAX_WEBHOOK_BODY_BYTES)
        if read_err is not None:
            return read_err

        # Load Paymos Settings; if missing or misconfigured, keep secrets=() so
        # WebhookProcessor emits the exact uniform 401 invalid_webhook_signature.
        secrets: tuple[str, ...] = ()
        tolerance_seconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        expected_project_id: Optional[str] = None
        require_project_id = False
        expected_is_test: Optional[bool] = None
        integration_enabled = False
        try:
            settings = _get_settings_doc(frappe)
            secrets = _extract_webhook_secrets_from_settings(settings)
            expected_is_test = _resolve_expected_is_test_from_settings(settings)
            integration_enabled = bool(getattr(settings, "enabled", 0))
            tol_raw = getattr(
                settings, "webhook_tolerance_seconds", DEFAULT_WEBHOOK_TOLERANCE_SECONDS
            )
            if tol_raw not in (None, ""):
                tolerance_seconds = int(tol_raw)
            proj_raw = getattr(settings, "project_id", None)
            if isinstance(proj_raw, str) and proj_raw.strip():
                expected_project_id = proj_raw.strip()
            require_project_id = bool(getattr(settings, "require_project_id_match", 0))
        except Exception:
            secrets = ()
            expected_is_test = None
            integration_enabled = False

        # Use Frappe DB dedup store when Frappe DB/get_doc is available.
        store: EventDeduplicationStore = (
            FrappeWebhookEventStore(frappe)
            if callable(getattr(frappe, "get_doc", None)) and getattr(frappe, "db", None) is not None
            else _STANDALONE_DEDUPLICATOR
        )

        def _dispatch_hooks(event: dict[str, Any]) -> None:
            try:
                _emit_frappe_webhook_hooks(frappe, event)
            except Exception as exc:
                _safe_log_webhook_error(
                    frappe,
                    "Paymos Webhook Handler Error",
                    str(event.get("event_type", "unknown")),
                    type(exc).__name__,
                )
                raise

        return process_webhook_request(
            method=method,
            headers=req_headers,
            raw_body=raw_bytes,
            secrets=secrets,
            tolerance_seconds=tolerance_seconds,
            expected_project_id=expected_project_id,
            require_project_id=require_project_id,
            expected_is_test=expected_is_test,
            enabled=integration_enabled,
            store=store,
            on_event=_dispatch_hooks,
        )
    except Exception:
        logger.error("Unexpected failure in Paymos webhook endpoint.")
        body, status, hdrs = internal_error_problem(
            code="internal_error",
            detail="Webhook request could not be processed.",
        ).to_http_response()
        return _build_http_response(body, status, hdrs)


def _map_admin_error_response(exc: BaseException) -> Any:
    """Convert internal exceptions to safe RFC 9457 ProblemDetails with zero secret/exc leak."""
    if isinstance(exc, PermissionError) or type(exc).__name__ == "PermissionError":
        body, status, hdrs = forbidden_problem().to_http_response()
        return _build_http_response(body, status, hdrs)
    if isinstance(exc, _IntegrationDisabledError):
        return _problem_response(
            503,
            "integration_disabled",
            "Paymos Crypto Payments is disabled.",
        )
    if isinstance(exc, (PaymosConfigurationError, ValueError, TypeError)):
        body, status, hdrs = validation_problem(
            "Invalid Paymos configuration or request parameters."
        ).to_http_response()
        return _build_http_response(body, status, hdrs)
    if isinstance(exc, PaymosApiError):
        safe_status = exc.status if 400 <= exc.status <= 599 else 502
        safe_code = exc.code if exc.code else "paymos_api_error"
        return _problem_response(
            safe_status,
            safe_code,
            "Paymos API rejected the request.",
        )
    if isinstance(exc, (PaymosRedirectError, PaymosResponseTooLargeError, PaymosTransportError)):
        return _problem_response(
            502,
            "paymos_upstream_error",
            "Unable to complete HTTPS request to https://api.paymos.io.",
        )
    if isinstance(exc, PaymosError):
        return _problem_response(
            502,
            "paymos_error",
            "Paymos payment operation failed.",
        )
    body, status, hdrs = internal_error_problem(
        code="internal_error",
        detail="An internal error occurred while processing the Paymos request.",
    ).to_http_response()
    return _build_http_response(body, status, hdrs)


def _parse_bool(value: Any, field_name: str) -> bool:
    """Strictly parse a boolean from Python bool, 0/1 int, or form-encoded string."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise ValueError(f"{field_name} must be a boolean.")
    if isinstance(value, str) and value.isascii():
        normalized = value.strip().lower()
        if normalized in ("true", "1"):
            return True
        if normalized in ("false", "0"):
            return False
    raise ValueError(f"{field_name} must be a boolean ('true', 'false', '1', or '0').")


def _parse_optional_int(value: Any, field_name: str, *, min_val: int, max_val: int) -> Optional[int]:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an integer.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not (stripped and stripped.isascii() and stripped.isdigit()):
            raise ValueError(f"{field_name} must be an ASCII integer.")
        parsed = int(stripped)
    else:
        raise ValueError(f"{field_name} must be an integer.")
    if not (min_val <= parsed <= max_val):
        raise ValueError(f"{field_name} must be between {min_val} and {max_val}.")
    return parsed


def _parse_optional_products(products: Any) -> Optional[list[dict[str, Any]]]:
    if products is None or products == "":
        return None
    raw = products
    if isinstance(products, str):
        raw = strict_json_loads(products)
    if not isinstance(raw, list) or not (1 <= len(raw) <= 50):
        raise ValueError("products must be a JSON list with 1 to 50 items.")
    items: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValueError("Each product item must be a JSON object.")
        items.append(dict(item))
    return items


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def test_connection(verify_auth: Any = True) -> Any:
    """Admin-only connectivity & HMAC verification check against ``https://api.paymos.io``.

    Requires Frappe ``System Manager`` role. Works even when ``Paymos Settings.enabled``
    is ``0`` so administrators can verify credentials before enabling live traffic.
    Never returns raw secrets.
    """
    try:
        frappe_mod = _require_system_manager()
        should_verify_auth = _parse_bool(verify_auth, "verify_auth")
        settings = _get_settings_doc(frappe_mod)
        client = _build_client_from_settings(
            settings, key_role="payment", allow_unauthenticated=True
        )
        time_data = client.get_time(authenticated=False)
        server_time = int(time_data["server_time"])
        local_time = int(time.time())
        skew_seconds = local_time - server_time

        auth_verified = False
        if should_verify_auth and client.has_credentials:
            client.list_invoices(limit=1)
            auth_verified = True

        api_key = getattr(settings, "api_key", None) or ""
        payout_key = getattr(settings, "payout_api_key", None) or ""
        return {
            "ok": True,
            "enabled": bool(getattr(settings, "enabled", 0)),
            "api_base_url": API_BASE_URL,
            "server_time": server_time,
            "local_time": local_time,
            "skew_seconds": skew_seconds,
            "environment": client.environment or "unconfigured",
            "auth_verified": auth_verified,
            "api_key_masked": mask_api_key(api_key),
            "payout_key_configured": bool(
                payout_key and _read_password_only(settings, "payout_api_secret")
            ),
            "webhook_secret_configured": bool(_extract_webhook_secrets_from_settings(settings)),
        }
    except Exception as exc:
        return _map_admin_error_response(exc)


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def create_payment_invoice(
    amount: str,
    currency: Optional[str] = None,
    external_order_id: str = "",
    project_id: Optional[str] = None,
    network: Optional[str] = None,
    customer_fee_percent: Optional[Any] = None,
    client_id: Optional[str] = None,
    products: Optional[Any] = None,
) -> Any:
    """Admin-only helper creating a Paymos Hosted Checkout invoice via ``POST /v1/invoices``.

    Requires Frappe ``System Manager`` role and ``Paymos Settings.enabled == 1``.
    Strictly validates currency minor units, rejects ``network`` for fiat currencies,
    inherits ``default_network`` only for crypto assets, and allowlists ``payment_url``.
    """
    try:
        frappe_mod = _require_system_manager()
        settings = _get_settings_doc(frappe_mod)
        _require_integration_enabled(settings)

        resolved_project = (
            project_id.strip()
            if isinstance(project_id, str) and project_id.strip()
            else str(getattr(settings, "project_id", "") or "").strip()
        )
        if not resolved_project:
            raise ValueError("project_id is required.")

        resolved_currency = (
            currency.strip().upper()
            if isinstance(currency, str) and currency.strip()
            else str(getattr(settings, "default_currency", "USD") or "USD").strip().upper()
        )
        if not is_supported_currency(resolved_currency):
            raise ValueError("Unsupported currency.")

        clean_amount = validate_currency_amount(amount, resolved_currency)
        if not isinstance(external_order_id, str) or not external_order_id.strip():
            raise ValueError("external_order_id is required.")

        resolved_network: Optional[str] = None
        if isinstance(network, str) and network.strip():
            if not is_crypto_asset(resolved_currency):
                raise ValueError("network cannot be specified for fiat invoice currencies.")
            resolved_network = network.strip().upper()
        elif is_crypto_asset(resolved_currency):
            default_net = getattr(settings, "default_network", None)
            if isinstance(default_net, str) and default_net.strip():
                resolved_network = default_net.strip().upper()
        if resolved_network is not None and not is_deposit_network(resolved_network):
            raise ValueError("Unsupported deposit network.")

        fee_input = (
            customer_fee_percent
            if customer_fee_percent not in (None, "")
            else getattr(settings, "customer_fee_percent", None)
        )
        resolved_fee = _parse_optional_int(
            fee_input, "customer_fee_percent", min_val=0, max_val=100
        )
        parsed_products = _parse_optional_products(products)

        client = _build_client_from_settings(settings, key_role="payment")
        invoice = client.create_invoice(
            project_id=resolved_project,
            amount=clean_amount,
            currency=resolved_currency,
            external_order_id=external_order_id.strip(),
            network=resolved_network,
            customer_fee_percent=resolved_fee,
            client_id=client_id.strip() if isinstance(client_id, str) and client_id.strip() else None,
            products=parsed_products,
        )

        payment_url = invoice.get("payment_url")
        if payment_url is not None:
            payment_url = validate_checkout_url(payment_url)

        return {
            "invoice_id": invoice.get("invoice_id"),
            "project_id": invoice.get("project_id"),
            "status": invoice.get("status"),
            "is_final": bool(invoice.get("is_final", False)),
            "is_test": bool(invoice.get("is_test", client.is_sandbox)),
            "payment_url": payment_url,
            "order": invoice.get("order"),
            "created_at": invoice.get("created_at"),
            "updated_at": invoice.get("updated_at"),
        }
    except Exception as exc:
        return _map_admin_error_response(exc)


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def get_payment_invoice(invoice_id: str) -> Any:
    """Admin-only helper retrieving a Paymos invoice via ``GET /v1/invoices/{id}``."""
    try:
        frappe_mod = _require_system_manager()
        clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        settings = _get_settings_doc(frappe_mod)
        _require_integration_enabled(settings)
        client = _build_client_from_settings(settings, key_role="payment")
        invoice = client.get_invoice(clean_id)
        if invoice.get("payment_url") is not None:
            validate_checkout_url(invoice["payment_url"])
        return invoice
    except Exception as exc:
        return _map_admin_error_response(exc)


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def cancel_payment_invoice(invoice_id: str, reason: str) -> Any:
    """Admin-only helper cancelling an open Paymos invoice via ``POST /v1/invoices/{id}/cancel``."""
    try:
        frappe_mod = _require_system_manager()
        clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        settings = _get_settings_doc(frappe_mod)
        _require_integration_enabled(settings)
        client = _build_client_from_settings(settings, key_role="payment")
        return client.cancel_invoice(clean_id, reason=reason)
    except Exception as exc:
        return _map_admin_error_response(exc)


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def confirm_invoice_payment(invoice_id: str, currency: str, network: str) -> Any:
    """Admin-only helper confirming crypto asset/network on an invoice."""
    try:
        frappe_mod = _require_system_manager()
        clean_id = validate_resource_id(invoice_id, field_name="invoice_id")
        if not is_crypto_asset(currency) or not is_deposit_network(network):
            raise ValueError("Unsupported crypto asset or deposit network.")
        settings = _get_settings_doc(frappe_mod)
        _require_integration_enabled(settings)
        client = _build_client_from_settings(settings, key_role="payment")
        return client.confirm_invoice_payment(clean_id, currency=currency, network=network)
    except Exception as exc:
        return _map_admin_error_response(exc)


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def get_merchant_balances() -> Any:
    """Admin-only helper retrieving unified per-asset merchant balances via ``GET /v1/balances``."""
    try:
        frappe_mod = _require_system_manager()
        settings = _get_settings_doc(frappe_mod)
        _require_integration_enabled(settings)
        client = _build_client_from_settings(settings, key_role="payout")
        balances = client.get_balances()
        return {
            "api_base_url": API_BASE_URL,
            "environment": client.environment,
            "balances": balances,
        }
    except Exception as exc:
        return _map_admin_error_response(exc)


@_frappe_whitelist(allow_guest=False, methods=["POST"])
def cancel_payout_withdrawal(withdrawal_id: str, reason: str) -> Any:
    """Admin-only helper cancelling a withdrawal via ``POST /v1/withdrawals/{id}/cancel``."""
    try:
        frappe_mod = _require_system_manager()
        clean_id = validate_resource_id(withdrawal_id, field_name="withdrawal_id")
        settings = _get_settings_doc(frappe_mod)
        _require_integration_enabled(settings)
        client = _build_client_from_settings(settings, key_role="payout")
        return client.cancel_withdrawal(clean_id, reason=reason)
    except Exception as exc:
        return _map_admin_error_response(exc)
