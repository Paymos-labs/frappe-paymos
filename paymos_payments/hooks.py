# SPDX-License-Identifier: MIT
"""Frappe v15/v16 app manifest and hook definitions for ``paymos_payments``."""

from __future__ import annotations

from . import __version__ as app_version

app_name = "paymos_payments"
app_title = "Paymos Crypto Payments"
app_publisher = "Paymos Labs"
app_description = (
    "Accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT in "
    "Frappe and ERPNext via the custodial Paymos Merchant API v1."
)
app_email = "support@paymos.io"
app_license = "MIT"
app_home = "https://paymos.io/docs/overview"

# Works on standalone Frappe v15/v16 as well as ERPNext sites.
# Keep manifest assignments unannotated for frappe/bench regex parsing.
required_apps = []

# Standard Frappe document event hooks (extensible by downstream apps).
doc_events = {}

# Custom Frappe hook emitted by paymos_payments.api.handle_webhook after
# fail-closed X-Webhook-Signature verification and atomic event_id claim.
# Downstream ERPNext or custom Frappe apps can register callables here:
#   paymos_webhook_received = ["my_app.billing.on_paymos_webhook"]
paymos_webhook_received = []

# Canonical public webhook endpoint metadata (HMAC-SHA256 authenticated).
paymos_webhook_endpoint = "/api/method/paymos_payments.api.handle_webhook"
whitelisted_webhook_methods = [
    "paymos_payments.api.handle_webhook",
]

__all__ = [
    "app_description",
    "app_email",
    "app_home",
    "app_license",
    "app_name",
    "app_publisher",
    "app_title",
    "app_version",
    "doc_events",
    "paymos_webhook_endpoint",
    "paymos_webhook_received",
    "required_apps",
    "whitelisted_webhook_methods",
]
