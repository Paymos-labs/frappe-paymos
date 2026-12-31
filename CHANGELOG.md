# Changelog

All notable changes to `paymos_payments` (Frappe / ERPNext) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.4] - 2026-12-31

- fix(frappe-paymos): assert SemVer instead of 1.0.0 in wheel install smoke test

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix remaining 4 Tier-2 CI failures (better-auth, datocms, frappe, raycast)

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added
- Initial production release of `paymos_payments` for Frappe Framework & ERPNext v15/v16 using PEP 621 / `flit_core` packaging with zero third-party runtime dependencies.
- Pure-Python 3.10+ Paymos Merchant API v1 core (`paymos_payments.paymos`: `catalog`, `redact`, `problem`, `signer`, `client`, `webhook`) passing all 20/20 canonical conformance vectors (`contract.json`).
- `Paymos Settings` Single DocType (`System Manager` only) with Frappe encrypted `Password` fields (`api_secret`, `payout_api_secret`, `webhook_secret`, `previous_webhook_secret`) read exclusively via `get_password()`.
- `Paymos Webhook Event` deduplication DocType (`autoname = "field:event_id"`) with atomic claim and rollback/release on downstream hook errors.
- Public fail-closed `POST /api/method/paymos_payments.api.handle_webhook` endpoint with exact raw-byte reading (`1 MiB` cap), dual-secret `X-Webhook-Signature` rotation, `paymos_webhook_received` Frappe hook emission, and strict RFC 9457 `ProblemDetails` responses.
- `System Manager`-restricted whitelisted helpers: `test_connection`, `create_payment_invoice`, `get_payment_invoice`, `cancel_payment_invoice`, `confirm_invoice_payment`, `get_merchant_balances`, and `cancel_payout_withdrawal`.
