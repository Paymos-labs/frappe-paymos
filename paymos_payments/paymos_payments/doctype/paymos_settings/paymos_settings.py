# SPDX-License-Identifier: MIT
"""Controller for the ``Paymos Settings`` Single DocType.

All secrets (``api_secret``, ``payout_api_secret``, ``webhook_secret``,
``previous_webhook_secret``) are Frappe ``Password`` fields read exclusively
via ``self.get_password(..., raise_exception=False)`` and are never exposed
in plaintext summaries or validation messages.
"""

from __future__ import annotations

import math
import re
from typing import Any, Optional

from paymos_payments.paymos.catalog import (
    API_BASE_URL,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_TIMEOUT_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    is_deposit_network,
    is_supported_currency,
)
from paymos_payments.paymos.client import (
    PaymosClient,
    validate_api_key,
    validate_api_secret,
)
from paymos_payments.paymos.problem import PaymosConfigurationError
from paymos_payments.paymos.redact import mask_api_key, redact_secrets
from paymos_payments.paymos.webhook import (
    _validate_single_secret,
    classify_webhook_secret_environment,
)

try:
    import frappe  # type: ignore[import-not-found]
    from frappe.model.document import Document as _BaseDocument  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised in standalone mode
    frappe = None

    class _BaseDocument:  # type: ignore[no-redef]
        """Lightweight standalone stand-in when Frappe is not installed."""

        def __init__(self, values: Optional[dict[str, Any]] = None) -> None:
            self._passwords: dict[str, str] = {}
            if values:
                for key, val in values.items():
                    setattr(self, key, val)

        def get_password(
            self, fieldname: str, raise_exception: bool = True
        ) -> Optional[str]:
            val = self._passwords.get(fieldname)
            if not val and raise_exception:
                raise ValueError(f"Password field '{fieldname}' is not set.")
            return val


_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MASKED_PASSWORD_RE = re.compile(r"^\*+$")


def _throw_validation_error(message: str) -> None:
    safe_msg = redact_secrets(message)
    if frappe is not None and callable(getattr(frappe, "throw", None)):
        frappe.throw(safe_msg)
    raise PaymosConfigurationError(safe_msg)


def _read_password_only(doc: Any, fieldname: str) -> Optional[str]:
    """Read a Password field exclusively via ``doc.get_password(...)``."""
    getter = getattr(doc, "get_password", None)
    if not callable(getter):
        return None
    try:
        value = getter(fieldname, raise_exception=False)
    except TypeError:
        try:
            value = getter(fieldname)
        except Exception:
            return None
    except Exception:
        return None
    if not isinstance(value, str) or not value or _MASKED_PASSWORD_RE.fullmatch(value):
        return None
    return value


class PaymosSettings(_BaseDocument):
    """Frappe Single DocType controller for Paymos Crypto Payments configuration."""

    def validate(self) -> None:
        """Validate Paymos key/secret pairs, environment parity, currency, and bounds."""
        project_id = getattr(self, "project_id", None)
        if project_id:
            if (
                not isinstance(project_id, str)
                or not project_id.strip()
                or len(project_id.strip()) > 128
                or _CONTROL_OR_LINE_SEP_RE.search(project_id)
            ):
                _throw_validation_error(
                    "Paymos Project ID must be 1-128 characters without control characters."
                )

        default_currency = getattr(self, "default_currency", None)
        if default_currency:
            if not isinstance(default_currency, str) or not is_supported_currency(default_currency):
                _throw_validation_error(
                    "Default Invoice Currency must be one of Paymos's 45 ISO 4217 fiat "
                    "currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
                )

        default_network = getattr(self, "default_network", None)
        if default_network:
            if not isinstance(default_network, str) or not is_deposit_network(default_network):
                _throw_validation_error(
                    "Default Deposit Network must be one of Paymos's 13 supported deposit networks."
                )

        fee_pct = getattr(self, "customer_fee_percent", 0)
        if fee_pct is not None and fee_pct != "":
            try:
                fee_int = int(fee_pct)
            except (TypeError, ValueError):
                fee_int = -1
            if isinstance(fee_pct, bool) or not (0 <= fee_int <= 100):
                _throw_validation_error(
                    "Customer Fee Pass-Through (%) must be an integer between 0 and 100."
                )

        tolerance = getattr(self, "webhook_tolerance_seconds", DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        if tolerance is not None and tolerance != "":
            try:
                tol_int = int(tolerance)
            except (TypeError, ValueError):
                tol_int = -1
            if isinstance(tolerance, bool) or not (
                MIN_WEBHOOK_TOLERANCE_SECONDS <= tol_int <= MAX_WEBHOOK_TOLERANCE_SECONDS
            ):
                _throw_validation_error(
                    f"Webhook Replay Tolerance must be an integer between "
                    f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
                )

        timeout = getattr(self, "request_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
        if timeout is not None and timeout != "":
            try:
                timeout_float = float(timeout)
            except (TypeError, ValueError):
                timeout_float = -1.0
            if (
                isinstance(timeout, bool)
                or not math.isfinite(timeout_float)
                or not (MIN_TIMEOUT_SECONDS <= timeout_float <= MAX_TIMEOUT_SECONDS)
            ):
                _throw_validation_error(
                    f"API Request Timeout must be between {MIN_TIMEOUT_SECONDS} and "
                    f"{MAX_TIMEOUT_SECONDS} seconds."
                )

        # Validate Payment key/secret pair (pk_test_* / pk_live_* + matching sk_*).
        api_key = getattr(self, "api_key", None)
        api_secret = _read_password_only(self, "api_secret")
        payment_env: Optional[str] = None
        if api_key:
            try:
                _, key_type, payment_env = validate_api_key(api_key)
            except PaymosConfigurationError:
                _throw_validation_error(
                    "Payment API Key must start with pk_test_ (Sandbox) or pk_live_ (Production)."
                )
                return
            if key_type != "payment":
                _throw_validation_error(
                    "Payment API Key must be a payment key (pk_test_* or pk_live_*), not a payout key."
                )
        if api_secret:
            expected_env = payment_env or (
                "live" if api_secret.startswith("sk_live_") else "test"
            )
            try:
                validate_api_secret(api_secret, expected_env)
            except PaymosConfigurationError:
                _throw_validation_error(
                    "Payment API Secret must be a valid sk_test_* or sk_live_* secret "
                    "matching the Payment API Key environment."
                )

        # Validate optional Payout key/secret pair (rk_test_* / rk_live_* + matching sk_*).
        payout_key = getattr(self, "payout_api_key", None)
        payout_secret = _read_password_only(self, "payout_api_secret")
        payout_env: Optional[str] = None
        if payout_key:
            try:
                _, payout_type, payout_env = validate_api_key(payout_key)
            except PaymosConfigurationError:
                _throw_validation_error(
                    "Payout API Key must start with rk_test_ (Sandbox) or rk_live_ (Production)."
                )
                return
            if payout_type != "payout":
                _throw_validation_error(
                    "Payout API Key must be a payout key (rk_test_* or rk_live_*), not a payment key."
                )
        if payout_secret:
            expected_payout_env = payout_env or (
                "live" if payout_secret.startswith("sk_live_") else "test"
            )
            try:
                validate_api_secret(payout_secret, expected_payout_env)
            except PaymosConfigurationError:
                _throw_validation_error(
                    "Payout API Secret must be a valid sk_test_* or sk_live_* secret "
                    "matching the Payout API Key environment."
                )

        # Validate optional Webhook secrets (never API keys or API secrets) and explicit env parity.
        seen_wh_envs: set[str] = set()
        for field_label, field_name in (
            ("Primary Webhook Secret", "webhook_secret"),
            ("Previous Webhook Secret", "previous_webhook_secret"),
        ):
            wh_secret = _read_password_only(self, field_name)
            if not wh_secret:
                continue
            if _validate_single_secret(wh_secret) is None:
                _throw_validation_error(
                    f"{field_label} must be a valid Paymos webhook signing secret (whsec_*), "
                    "never an API key or API signing secret."
                )
            wh_env = classify_webhook_secret_environment(wh_secret)
            if wh_env is not None:
                if payment_env is not None and wh_env != payment_env:
                    _throw_validation_error(
                        f"{field_label} environment ({wh_env}) does not match "
                        f"Payment API Key environment ({payment_env})."
                    )
                seen_wh_envs.add(wh_env)
        if len(seen_wh_envs) > 1:
            _throw_validation_error(
                "Primary Webhook Secret and Previous Webhook Secret must belong to "
                "the same Paymos environment."
            )

    def get_timeout_seconds(self) -> float:
        raw = getattr(self, "request_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
        try:
            val = float(raw) if raw not in (None, "") else DEFAULT_TIMEOUT_SECONDS
        except (TypeError, ValueError):
            return DEFAULT_TIMEOUT_SECONDS
        if not math.isfinite(val) or not (MIN_TIMEOUT_SECONDS <= val <= MAX_TIMEOUT_SECONDS):
            return DEFAULT_TIMEOUT_SECONDS
        return val

    def get_webhook_tolerance_seconds(self) -> int:
        raw = getattr(self, "webhook_tolerance_seconds", DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        try:
            val = int(raw) if raw not in (None, "") else DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        except (TypeError, ValueError):
            return DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        if not (MIN_WEBHOOK_TOLERANCE_SECONDS <= val <= MAX_WEBHOOK_TOLERANCE_SECONDS):
            return DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        return val

    def get_webhook_secrets(self) -> tuple[str, ...]:
        """Return configured webhook secrets read exclusively via ``get_password()``."""
        secrets: list[str] = []
        for field_name in ("webhook_secret", "previous_webhook_secret"):
            val = _read_password_only(self, field_name)
            if val and val not in secrets:
                secrets.append(val)
        return tuple(secrets)

    def get_payment_client(self, **client_kwargs: Any) -> PaymosClient:
        """Build a ``PaymosClient`` configured with Payment credentials via ``get_password()``."""
        api_key = getattr(self, "api_key", None)
        api_secret = _read_password_only(self, "api_secret")
        if not api_key or not api_secret:
            raise PaymosConfigurationError(
                "Paymos Payment API Key and Payment API Secret must be configured in Paymos Settings."
            )
        client = PaymosClient(
            api_key=api_key,
            api_secret=api_secret,
            timeout_seconds=client_kwargs.pop("timeout_seconds", self.get_timeout_seconds()),
            **client_kwargs,
        )
        if client.key_type != "payment":
            raise PaymosConfigurationError(
                "Configured Payment API Key must be a pk_test_* or pk_live_* payment key."
            )
        return client

    def get_payout_client(self, **client_kwargs: Any) -> PaymosClient:
        """Build a ``PaymosClient`` configured with Payout credentials via ``get_password()``."""
        payout_key = getattr(self, "payout_api_key", None)
        payout_secret = _read_password_only(self, "payout_api_secret")
        if not payout_key or not payout_secret:
            raise PaymosConfigurationError(
                "Paymos Payout API Key and Payout API Secret must be configured in Paymos Settings."
            )
        client = PaymosClient(
            api_key=payout_key,
            api_secret=payout_secret,
            timeout_seconds=client_kwargs.pop("timeout_seconds", self.get_timeout_seconds()),
            **client_kwargs,
        )
        if client.key_type != "payout":
            raise PaymosConfigurationError(
                "Configured Payout API Key must be an rk_test_* or rk_live_* payout key."
            )
        return client

    def as_safe_summary(self) -> dict[str, Any]:
        """Return strictly non-secret configuration metadata safe for admin diagnostics."""
        api_key = getattr(self, "api_key", None) or ""
        payout_key = getattr(self, "payout_api_key", None) or ""
        env = "unconfigured"
        if isinstance(api_key, str) and api_key.startswith("pk_live_"):
            env = "live"
        elif isinstance(api_key, str) and api_key.startswith("pk_test_"):
            env = "test"
        return {
            "enabled": bool(getattr(self, "enabled", 0)),
            "api_base_url": API_BASE_URL,
            "environment": env,
            "project_id": getattr(self, "project_id", None) or "",
            "default_currency": getattr(self, "default_currency", None) or "USD",
            "default_network": getattr(self, "default_network", None) or "",
            "api_key_masked": mask_api_key(api_key),
            "payout_api_key_masked": mask_api_key(payout_key),
            "has_api_secret": _read_password_only(self, "api_secret") is not None,
            "has_payout_api_secret": _read_password_only(self, "payout_api_secret") is not None,
            "has_webhook_secret": _read_password_only(self, "webhook_secret") is not None,
            "has_previous_webhook_secret": (
                _read_password_only(self, "previous_webhook_secret") is not None
            ),
            "webhook_tolerance_seconds": self.get_webhook_tolerance_seconds(),
            "request_timeout_seconds": self.get_timeout_seconds(),
        }
