# Paymos Crypto Payments for Frappe & ERPNext (`paymos_payments`)

Official open-source **Frappe Framework & ERPNext (v15 / v16)** application integrating the [Paymos](https://paymos.io) Merchant API v1 with **zero third-party Python runtime dependencies** beyond Frappe and the Python 3.10+ standard library.

Built for ERPNext merchants, SaaS platforms, B2B wholesalers, and Frappe Cloud sites that want to invoice customers in fiat or crypto and settle in unified merchant balances without third-party SDK bloat.

## Key Capabilities

- **Full Paymos Merchant API v1 Client (`paymos_payments.paymos`):**
  - Locked strictly to the single canonical HTTPS API host `https://api.paymos.io` shared by Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
  - Canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` + `X-Request-Timestamp: {unix_seconds}`), RFC 3986 canonical query encoding, empty-body hashing (`""`), TLS 1.2+, redirect refusal, bounded 4 MiB streaming response cap, and automatic retry backoff on safe methods and HTTP `429`.
  - Complete live wire contracts: `GET /v1/time`, `GET /v1/balances` (top-level JSON array via `rk_*`), `POST /v1/invoices`, `GET /v1/invoices`, `GET /v1/invoices/{id}`, `POST /v1/invoices/{id}/cancel` (`{"reason": "..."}`), `POST /v1/invoices/{id}/confirm-payment` (`{"currency": "...", "network": "..."}`), `POST /v1/withdrawals`, `POST /v1/withdrawals/{id}/cancel`, `POST /v1/refunds`, `POST /v1/payment-channels`, and Sandbox simulation routes (`/v1/sandbox/...`).
  - Strict Hosted Checkout URL allowlist accepting only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **Encrypted Frappe DocTypes & `System Manager` RBAC:**
  - `Paymos Settings` (Single DocType): stores `api_secret`, `payout_api_secret`, `webhook_secret`, and `previous_webhook_secret` strictly as Frappe `Password` fields read exclusively via `doc.get_password(...)`, restricted to `System Manager`.
  - `Paymos Webhook Event`: idempotent `event_id` unique primary key (`autoname = "field:event_id"`) preventing duplicate event execution across concurrent Frappe workers, with atomic lock release when a downstream hook fails so Paymos retries cleanly.
- **Fail-Closed Signed Webhook Handler (`POST /api/method/paymos_payments.api.handle_webhook`):**
  - Reads exact raw request bytes in bounded chunks with a hard `1 MiB` limit (`_cached_data` / `request.stream.read(65536)` / `request.get_data(cache=False, as_text=False)` fallback) and strict RFC 9112 framing header validation.
  - Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) over `{t}.{raw_utf8_body}` using constant-time `hmac.compare_digest` across every `(secret, v1)` pair with dual-secret rotation (`webhook_secret` + `previous_webhook_secret`) and replay window enforcement (default `300s`).
  - Enforces the `Paymos Settings.enabled` kill-switch only after signature verification succeeds (zero unauthenticated configuration oracle), returning `503 integration_disabled` without claiming `event_id` so Paymos retries once re-enabled.
  - Emits the custom Frappe hook `paymos_webhook_received` so ERPNext or custom apps can reconcile `Sales Invoice` or `Payment Entry` records.
  - Emits strict **RFC 9457 `ProblemDetails`** (`application/problem+json; charset=utf-8`, `type: https://paymos.io/docs/errors/codes#<code>`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with zero raw exception or secret leaks.
- **Standalone & Frappe Dual-Mode:** The pure-Python `paymos_payments.paymos` package runs both inside a Frappe bench and standalone in Python 3.10–3.13 scripts without Frappe installed.

## Supported Assets, Networks & Pricing

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset:

- **5 Supported Assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and **1 gold-backed asset** (`XAUT`, 6 invoice decimal places). See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **13 Mainnet Deposit Networks (11 Withdrawal Networks):** `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` *(deposit-only)*, `SUI` *(deposit-only)*, and `PLASMA`.
- **45 ISO 4217 Fiat Invoicing Currencies:** Exact minor-unit validation (`0` decimals for `JPY`, `KRW`, `VND`, `CLP`; `3` decimals for `BHD`, `KWD`; `2` decimals for the remaining 39 currencies).
- **Pricing:** Standard **1.0%** incoming processing fee per settled transfer (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Self-Serve Onboarding:** Create a Paymos account and start testing in Sandbox or live in Production with no KYC/KYB gating at sign-up. See [Testing & Sandbox](https://paymos.io/docs/testing).

## Installation

### Frappe Cloud Marketplace
Install **Paymos Crypto Payments** (`paymos_payments`) directly on your Frappe Cloud site from the Marketplace **Payments** category.

### Self-Hosted Frappe Bench (v15 / v16)
```bash
bench get-app https://github.com/Paymos-labs/frappe-paymos
bench --site <your-site> install-app paymos_payments
bench --site <your-site> migrate
```

## Configuration

1. Sign in as a **System Manager** and open **Paymos Settings**.
2. Enter your **Paymos Project ID** (`prj_*`), **Payment API Key** (`pk_test_*` for Sandbox or `pk_live_*` for Production), and **Payment API Secret** (`sk_test_*` or `sk_live_*`).
3. *(Optional)* Enter your **Payout API Key** (`rk_test_*` / `rk_live_*`) and **Payout API Secret** to query merchant balances (`GET /v1/balances`) and manage withdrawals.
4. Enter your **Primary Webhook Secret** (`whsec_*`) and optional **Previous Webhook Secret** for zero-downtime key rotation.
5. In the Paymos Merchant Dashboard (`https://app.paymos.io`), configure your webhook URL as:
   ```text
   https://<your-frappe-site>/api/method/paymos_payments.api.handle_webhook
   ```
   See [Webhooks](https://paymos.io/docs/webhooks) and [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify).
6. Call `paymos_payments.api.test_connection` as a **System Manager** to verify server clock alignment (`GET /v1/time`) and HMAC-SHA256 authentication against `https://api.paymos.io` (works before enabling **Enabled**).
7. Enable **Enabled** on **Paymos Settings** once connectivity checks pass.

### Mandatory Reverse-Proxy Hardening (Nginx)

Because Frappe's request lifecycle (`init_request()` / `make_form_dict()`) inspects incoming JSON bodies ahead of the whitelisted handler, configure an explicit `1m` body cap on the webhook route in Nginx (or your reverse proxy) so oversized requests are rejected at the edge before entering Python workers:

```nginx
location = /api/method/paymos_payments.api.handle_webhook {
    client_max_body_size 1m;
    proxy_pass http://frappe-bench-frappe;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## Handling Verified Webhooks in Your App

Register a handler in your Frappe / ERPNext app's `hooks.py`:

```python
# your_app/hooks.py
paymos_webhook_received = [
    "your_app.payments.handle_paymos_event",
]
```

```python
# your_app/payments.py
def handle_paymos_event(event: dict) -> None:
    if event["event_type"] == "invoice.paid":
        data = event["data"]
        # Reconcile ERPNext Sales Invoice / Payment Entry by external_order_id.
        # Raising an exception rolls back the DB transaction and releases the
        # Paymos Webhook Event claim so Paymos retries delivery safely.
```

## Standalone Python API

```python
from paymos_payments import PaymosClient, verify_webhook_signature

with PaymosClient(api_key="pk_test_your_key", api_secret="sk_test_your_secret") as client:
    invoice = client.create_invoice(
        project_id="prj_your_project",
        amount="47.00",
        currency="USD",
        external_order_id="ACC-SINV-2026-00001",
    )
    print(invoice["invoice_id"], invoice["payment_url"])
```

## Development & Testing

```bash
# Run full conformance (20/20 contract.json vectors) and Frappe unit test suite
python -m pytest -W error -v

# Verify PEP 517 flit_core wheel packaging
pip install --no-build-isolation --no-deps .
```

## Links & Documentation

- [Paymos Homepage](https://paymos.io)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Testing & Sandbox](https://paymos.io/docs/testing)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## License

Licensed under the **MIT License**. See [LICENSE](LICENSE).
