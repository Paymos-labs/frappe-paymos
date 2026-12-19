# SPDX-License-Identifier: MIT
"""Unit and security tests for ``paymos_payments.paymos.signer``."""

from __future__ import annotations

import pytest

from paymos_payments.paymos.signer import (
    build_canonical_query,
    encode_path_segment,
    normalize_signing_timestamp,
    rfc3986_encode,
    sha256_body_hash,
    sign_request_headers,
    validate_request_path,
)


def test_rfc3986_and_canonical_query_sorting() -> None:
    assert rfc3986_encode("a/b c~-._") == "a%2Fb%20c~-._"
    assert build_canonical_query(None) == ""
    assert build_canonical_query("") == ""
    assert build_canonical_query("?") == ""
    assert build_canonical_query({"b": "2", "a": ["z", "a"]}) == "?a=a&a=z&b=2"
    assert build_canonical_query("b=2&a=z&a=a") == "?a=a&a=z&b=2"

    for bad_query in ("a=1#frag", "a=1?b=2", "a=1&bad", "a=", "=1", "a=%ZZ", "a=1\r\n"):
        with pytest.raises(ValueError):
            build_canonical_query(bad_query)


def test_validate_request_path_blocks_traversal_and_smuggling() -> None:
    assert validate_request_path("/v1/invoices") == "/v1/invoices"
    assert validate_request_path("/v1/invoices/inv_123/cancel") == "/v1/invoices/inv_123/cancel"

    for bad_path in (
        "",
        "v1/invoices",
        "//evil.example/v1/time",
        "/v1//time",
        "/v1/../admin",
        "/v1/./time",
        "/v1/%2e%2e/admin",
        "/v1/%252e%252e/admin",
        "/v1/invoices%2fcancel",
        "/v1/invoices\\cancel",
        "/v1/time?a=1",
        "/v1/time#frag",
        "/v1/time\r\nX-Injected: 1",
        "/v1/time%0d%0a",
        "/v1/%ZZ",
    ):
        with pytest.raises(ValueError):
            validate_request_path(bad_path)


def test_encode_path_segment_rejects_unsafe_values() -> None:
    assert encode_path_segment("inv_abc-123") == "inv_abc-123"
    for bad_seg in ("", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a%20b", "a b", "a;b"):
        with pytest.raises(ValueError):
            encode_path_segment(bad_seg)


def test_empty_body_hash_is_never_sha256_of_empty_string() -> None:
    empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""
    assert sha256_body_hash("") != empty_sha


def test_sign_request_headers_validates_credentials_and_redacts_repr() -> None:
    signed = sign_request_headers(
        api_key="pk_test_demo",
        api_secret="sk_test_demo",
        timestamp=1700000000,
        method="post",
        path="/v1/invoices",
        body='{"amount":"10.00"}',
    )
    assert signed.headers["Authorization"].startswith("HMAC-SHA256 pk_test_demo:")
    assert signed.headers["X-Request-Timestamp"] == "1700000000"
    rendered = repr(signed)
    assert "sk_test_demo" not in rendered
    assert signed.signature not in rendered
    assert "[REDACTED]" in rendered

    # Reject swapped keys/secrets
    with pytest.raises(ValueError, match="secret prefixes"):
        sign_request_headers("sk_test_wrong", "sk_test_demo", 1700000000, "GET", "/v1/time")
    with pytest.raises(ValueError, match="never pk_"):
        sign_request_headers("pk_test_demo", "pk_test_wrong", 1700000000, "GET", "/v1/time")
    with pytest.raises(ValueError):
        sign_request_headers("pk_test:bad", "sk_test_demo", 1700000000, "GET", "/v1/time")
    with pytest.raises(ValueError):
        normalize_signing_timestamp(-1)
    with pytest.raises(ValueError):
        normalize_signing_timestamp("01700000000")
    with pytest.raises(ValueError):
        normalize_signing_timestamp(True)
