# Security Policy — `paymos_payments` (Frappe / ERPNext)

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (see also [Paymos Documentation](https://paymos.io/docs/overview)). Do not open public issues for undisclosed vulnerabilities.

## Security Architecture

### 1. Zero Third-Party Runtime Dependencies
- All HMAC-SHA256 request signing, `X-Webhook-Signature` verification, RFC 9457 `ProblemDetails` serialization, Hosted Checkout URL allowlisting, secret redaction, and HTTPS transport use Python 3.10+ standard library modules only.

### 2. Encrypted Frappe Secret Storage & RBAC
- **Encrypted `Password` Fields Only:** `api_secret`, `payout_api_secret`, `webhook_secret`, and `previous_webhook_secret` on `Paymos Settings` use Frappe's encrypted `Password` fieldtype and are read exclusively via `doc.get_password(..., raise_exception=False)`. Secrets are never stored in plaintext fields or returned by API helpers.
- **`System Manager` RBAC:** Both `Paymos Settings` and `Paymos Webhook Event` restrict Desk permissions exclusively to `System Manager`. Every administrative whitelisted method (`test_connection`, `create_payment_invoice`, `get_payment_invoice`, `cancel_payment_invoice`, `confirm_invoice_payment`, `get_merchant_balances`, `cancel_payout_withdrawal`) enforces `frappe.only_for("System Manager")` fail-closed.
- **Public Endpoint Isolation:** Only `paymos_payments.api.handle_webhook` is exposed with `allow_guest=True` (`POST` only) and is authenticated fail-closed by `X-Webhook-Signature` HMAC-SHA256.

### 3. Transport & Hosted Checkout Safety
- **Single Canonical Host:** All API calls are locked strictly to `https://api.paymos.io` (both Production and Sandbox).
- **TLS 1.2+ & Redirect Refusal:** Enforces TLS 1.2+ via `ssl.create_default_context()`, disables ambient proxy forwarding via `ProxyHandler({})`, and refuses all HTTP `3xx` redirects fail-closed via `NoRedirectHandler` so signed `Authorization` headers cannot leak across origins.
- **Bounded Limits:** Enforces bounded request timeouts, strict `Content-Length` consistency checks, a `4 MiB` API response cap, and a hard `1 MiB` webhook request body cap.
- **Strict Hosted Checkout URL Allowlist:** Accepts only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` with no query strings, fragments, custom ports (`:443`), trailing hostname dots, or path traversal.

### 4. Fail-Closed Webhook Verification, Atomic Deduplication & RFC 9457 Errors
- Reads exact raw UTF-8 body bytes with a hard `1 MiB` cap (`_cached_data` or chunked `request.stream.read(65536)` with early HTTP `413` abort before falling back to `request.get_data(cache=False, as_text=False)`). Because Frappe's `init_request()` / `make_form_dict()` runs prior to whitelisted handlers, production deployments must also cap the webhook route at the reverse proxy:
  ```nginx
  location = /api/method/paymos_payments.api.handle_webhook {
      client_max_body_size 1m;
  }
  ```
- Rejects conflicting, duplicate, or malformed `Content-Length`, `Transfer-Encoding`, `Content-Type`, and `X-Webhook-Signature` headers, and verifies `Content-Length == len(raw_body)`.
- Evaluates every `(secret, v1)` candidate pair in constant time using `hmac.compare_digest` without early exit, supporting dual-`v1=` headers and dual-secret rotation (`webhook_secret` + `previous_webhook_secret`).
- Emits identical `401 invalid_webhook_signature` RFC 9457 `ProblemDetails` whether secrets are missing, invalid, mismatched, or the integration is disabled (zero secret-presence or enabled-state oracle). Only after signature verification succeeds does a disabled integration return `503 integration_disabled` without claiming `event_id`.
- Claims `event_id` atomically inside a DB savepoint via the unique primary key on `Paymos Webhook Event` (`autoname = "field:event_id"`), safe on both MariaDB and PostgreSQL. If a downstream `paymos_webhook_received` hook raises, rolls back the DB transaction and permanently deletes the claim (`delete_permanently=True`) so Paymos can retry safely without `Deleted Document` table bloat.
- Every HTTP error response returns `Content-Type: application/problem+json; charset=utf-8`, `type: https://paymos.io/docs/errors/codes#<code>`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and zero raw exception messages or secrets.
