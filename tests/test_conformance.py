# SPDX-License-Identifier: MIT
"""Canonical Paymos SDK conformance tests for ``paymos_payments`` (Frappe / ERPNext).

Loads self-contained ``tests/fixtures/contract.json`` (byte-for-byte copy of
``plugins/sdk-conformance/contract.json``) and verifies ALL 20/20 vectors:
- Vector 01: post_signing
- Vector 02: post_empty_body_signing
- Vector 03: get_query_signing
- Vector 04: webhook (dual-v1 header rotation)
- Vectors 05-20: all 16 TON webhook vectors (raw, friendly, v1, v2)
Plus RFC 9457 ProblemDetails vectors, invoice product contracts, and exact
Paymos catalog inventories.
"""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

import pytest

from paymos_payments.paymos.catalog import (
    API_BASE_URL,
    CHECKOUT_BASE_URL,
    CRYPTO_ASSET_DECIMALS,
    CRYPTO_ASSETS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    MAX_RESPONSE_BYTES,
    MAX_WEBHOOK_BODY_BYTES,
    PAYMOS_ID_PREFIXES,
    PAYMOS_WITHDRAWAL_COMMISSION_PERCENT,
    REDUCED_MIN_INCOMING_FEE_PERCENT,
    STABLECOINS,
    STANDARD_INCOMING_FEE_PERCENT,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    build_checkout_url,
    get_currency_decimals,
    is_crypto_asset,
    is_deposit_network,
    is_deposit_only_network,
    is_fiat_currency,
    is_gold_backed_asset,
    is_invoice_status,
    is_safe_checkout_url,
    is_stablecoin,
    is_supported_currency,
    is_webhook_event_type,
    is_withdrawal_network,
    validate_checkout_url,
    validate_currency_amount,
)
from paymos_payments.paymos.problem import parse_problem_details
from paymos_payments.paymos.signer import (
    build_canonical_query,
    sha256_body_hash,
    sign_request_headers,
)
from paymos_payments.paymos.webhook import (
    parse_webhook_event,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

CONTRACT_PATH = pathlib.Path(__file__).resolve().parent / "fixtures" / "contract.json"
CONTRACT: dict[str, Any] = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
TON_VECTORS: list[dict[str, Any]] = list(CONTRACT["vectors"]["ton_webhooks"]["vectors"])


def test_canonical_paymos_inventory() -> None:
    assert CONTRACT["base_url"] == "https://api.paymos.io"
    assert API_BASE_URL == "https://api.paymos.io"
    assert CHECKOUT_BASE_URL == "https://checkout.paymos.io/invoice/"
    assert USER_AGENT.startswith(CONTRACT["user_agent_prefix"])
    assert re.fullmatch(r"paymos-frappe/\d+\.\d+\.\d+", USER_AGENT)
    assert MAX_RESPONSE_BYTES == 4 * 1024 * 1024
    assert MAX_WEBHOOK_BODY_BYTES == 1 * 1024 * 1024

    assert STANDARD_INCOMING_FEE_PERCENT == "1.0%"
    assert REDUCED_MIN_INCOMING_FEE_PERCENT == "0.3%"
    assert PAYMOS_WITHDRAWAL_COMMISSION_PERCENT == "0%"

    # 4 stablecoins (2 dp) strictly separate from 1 gold-backed asset XAUT (6 dp).
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_ASSETS) == 5
    assert CRYPTO_ASSET_DECIMALS["USDT"] == 2
    assert CRYPTO_ASSET_DECIMALS["USDC"] == 2
    assert CRYPTO_ASSET_DECIMALS["USD1"] == 2
    assert CRYPTO_ASSET_DECIMALS["DAI"] == 2
    assert CRYPTO_ASSET_DECIMALS["XAUT"] == 6
    assert is_stablecoin("USDT")
    assert "XAUT" not in STABLECOINS
    assert is_stablecoin(GOLD_BACKED_ASSETS[0]) is False
    assert is_gold_backed_asset("XAUT")
    assert is_crypto_asset("XAUT")

    # 13 mainnet deposit networks / 11 mainnet withdrawal networks (NEAR and SUI deposit-only).
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert is_deposit_network("TRC20")
    assert (
        is_deposit_network("NEAR")
        and is_deposit_only_network("NEAR")
        and not is_withdrawal_network("NEAR")
    )
    assert (
        is_deposit_network("SUI")
        and is_deposit_only_network("SUI")
        and not is_withdrawal_network("SUI")
    )
    assert is_withdrawal_network("PLASMA")

    # Exact 45 ISO 4217 fiat currencies & minor units (0/2/3).
    assert len(FIAT_CURRENCIES) == 45
    assert len(set(FIAT_CURRENCIES)) == 45
    assert set(FIAT_CURRENCIES) == set(FIAT_MINOR_UNITS.keys())
    assert len(SUPPORTED_CURRENCIES) == 50

    zero_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 0}
    three_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 3}
    two_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 2}
    assert zero_dp == {"JPY", "KRW", "VND", "CLP"}
    assert three_dp == {"BHD", "KWD"}
    assert len(two_dp) == 39

    assert is_fiat_currency("USD") and is_fiat_currency("TWD")
    assert is_supported_currency("XAUT") and is_supported_currency("KWD")
    assert get_currency_decimals("JPY") == 0
    assert get_currency_decimals("KWD") == 3
    assert get_currency_decimals("USD") == 2
    assert get_currency_decimals("XAUT") == 6

    assert validate_currency_amount("1500", "JPY") == "1500"
    assert validate_currency_amount("12.345", "KWD") == "12.345"
    assert validate_currency_amount("49.99", "USD") == "49.99"
    assert validate_currency_amount("0.012345", "XAUT") == "0.012345"
    with pytest.raises(ValueError, match="zero-decimal"):
        validate_currency_amount("10.5", "JPY")
    with pytest.raises(ValueError, match="at most 2"):
        validate_currency_amount("10.123", "USD")
    with pytest.raises(ValueError, match="at most 3"):
        validate_currency_amount("10.1234", "BHD")
    with pytest.raises(ValueError, match="greater than zero"):
        validate_currency_amount("0.00", "USD")

    # 9 InvoiceStatus & 18 webhook events.
    assert len(InvoiceStatus) == 9
    assert len(INVOICE_STATUSES) == 9
    assert is_invoice_status("awaiting_client")
    assert is_invoice_status("underpaid_waiting")
    assert len(WEBHOOK_EVENTS) == 18
    assert len(set(WEBHOOK_EVENTS)) == 18
    assert is_webhook_event_type("invoice.paid_late")
    assert is_webhook_event_type("withdrawal.completion_rewound")
    assert is_webhook_event_type("payment_channel.deposit.confirmed")
    assert PAYMOS_ID_PREFIXES == ("inv_", "wdr_", "pc_", "pcd_", "evt_", "prj_", "price_", "whsec_")


def test_hosted_checkout_url_strict_allowlist() -> None:
    assert build_checkout_url("inv_abc123") == "https://checkout.paymos.io/invoice/inv_abc123"
    assert validate_checkout_url("https://checkout.paymos.io/invoice/inv_orders_test_123") == (
        "https://checkout.paymos.io/invoice/inv_orders_test_123"
    )
    assert validate_checkout_url("https://pay.paymos.io/i/inv_prod_1") == (
        "https://pay.paymos.io/i/inv_prod_1"
    )

    for bad_url in (
        "",
        "http://checkout.paymos.io/invoice/inv_1",
        "javascript:alert(1)",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://checkout.paymos.io./invoice/inv_1",
        "https://pay.paymos.io:443/i/inv_1",
        "https://pay.paymos.io./i/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?foo=bar",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/../evil",
        "https://checkout.paymos.io/invoice/inv_1/extra",
        "https://pay.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/i/inv_1",
        "https://paymos.io" + "/i/inv_1",
        "https://paymos.io" + "/pay/inv_1",
        "https://evil-paymos.io/invoice/inv_1",
        "https://user:pass@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/sk_test_leak",
        "https://checkout.paymos.io/invoice/inv_1%0d%0aSet-Cookie:x=1",
    ):
        assert is_safe_checkout_url(bad_url) is False
        with pytest.raises(ValueError):
            validate_checkout_url(bad_url)


def test_vector_01_post_signing() -> None:
    vec = CONTRACT["vectors"]["post_signing"]
    signed = sign_request_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.signature == vec["signature"]
    assert signed.authorization == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_vector_02_post_empty_body_signing() -> None:
    vec = CONTRACT["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""
    signed = sign_request_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.string_to_sign.endswith("\n")
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.signature == vec["signature"]
    assert signed.authorization == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]


def test_vector_03_get_query_signing() -> None:
    vec = CONTRACT["vectors"]["get_query_signing"]
    built_query = build_canonical_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert built_query == vec["query"]
    signed = sign_request_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=built_query,
        body=vec["body"],
    )
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert signed.signature == vec["signature"]


def test_vector_04_webhook_dual_v1_rotation() -> None:
    vec = CONTRACT["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    res = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert res.valid is True
    assert res.matched_index == 1
    assert res.matched_secret_index == 0
    assert res.matched_signature == vec["signature"]
    assert res.signature_count == 2
    assert res.skew_seconds == 0

    event = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"

    # Boundary tolerance checks: 300s allowed, 301s rejected (past and future).
    assert verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] + 300
    )
    assert not verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] + 301
    )
    assert not verify_webhook_signature(
        vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=vec["now"] - 301
    )


@pytest.mark.parametrize("vector", TON_VECTORS, ids=[v["name"] for v in TON_VECTORS])
def test_vectors_05_to_20_ton_webhooks(vector: dict[str, Any]) -> None:
    assert len(TON_VECTORS) == 16
    secret = CONTRACT["vectors"]["ton_webhooks"]["secret"]
    now = CONTRACT["vectors"]["ton_webhooks"]["now"]
    raw_bytes = vector["raw_body"].encode("utf-8")

    assert verify_webhook_signature(
        raw_bytes,
        vector["header"],
        secret,
        tolerance_seconds=300,
        now_seconds=now,
    )
    event = parse_webhook_event(
        raw_bytes,
        vector["header"],
        secret,
        tolerance_seconds=300,
        now_seconds=now,
        require_known_event_type=True,
    )
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]

    for assertion in vector["expect"]:
        node: Any = event["data"]
        for key in assertion["path"]:
            node = node[key]
        assert node == assertion["value"]


def test_contract_problem_details_and_invoice_urls() -> None:
    flat_vec = CONTRACT["vectors"]["problem_details"]["flat"]
    flat = parse_problem_details(json.dumps(flat_vec), http_status=409)
    assert flat is not None
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.status == 409

    multi_vec = CONTRACT["vectors"]["problem_details"]["multi"]
    multi = parse_problem_details(json.dumps(multi_vec), http_status=400)
    assert multi is not None
    assert multi.code == "validation_failed"
    assert len(multi.errors) == 1
    assert multi.errors[0]["field"] == "address"

    invoices_vec = CONTRACT["vectors"]["invoices"]
    for key in (
        "create_single_product",
        "create_multi_product",
        "legacy_without_products",
        "null_products",
    ):
        payment_url = invoices_vec[key]["response"]["payment_url"]
        assert validate_checkout_url(payment_url) == payment_url
