# SPDX-License-Identifier: MIT
"""Unit and security tests for ``paymos_payments.paymos.problem`` and ``redact``."""

from __future__ import annotations

import json

from paymos_payments.paymos.catalog import PROBLEM_CONTENT_TYPE
from paymos_payments.paymos.problem import (
    PaymosApiError,
    build_problem_details,
    invalid_webhook_signature_problem,
    is_valid_problem_type_uri,
    parse_problem_details,
    parse_retry_after_seconds,
)
from paymos_payments.paymos.redact import (
    REDACTED,
    mask_api_key,
    redact_secrets,
    sanitize_headers,
    scrub_control_chars,
)


def test_problem_details_rfc9457_headers_and_serialization() -> None:
    prob = build_problem_details(
        400,
        "validation_failed",
        "Bad input with sk_test_hidden_val inside.",
        field="amount",
        errors=[{"code": "field_required", "field": "currency", "message": "Required."}],
    )
    body, status, headers = prob.to_http_response(
        extra_headers={"Allow": "POST", "Content-Type": "text/plain", "X-Bad": "a\r\nb"}
    )
    assert status == 400
    assert headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["Allow"] == "POST"
    assert "X-Bad" not in headers

    parsed = json.loads(body)
    assert parsed["type"] == "https://paymos.io/docs/errors/codes#validation_failed"
    assert parsed["status"] == 400
    assert parsed["code"] == "validation_failed"
    assert "sk_test_hidden_val" not in body
    assert REDACTED in parsed["detail"]


def test_uniform_invalid_webhook_signature_problem() -> None:
    body, status, headers = invalid_webhook_signature_problem().to_http_response()
    assert status == 401
    assert headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    payload = json.loads(body)
    assert payload == {
        "type": "https://paymos.io/docs/errors/codes#invalid_webhook_signature",
        "title": "Unauthorized",
        "status": 401,
        "detail": "The X-Webhook-Signature header is missing or invalid.",
        "code": "invalid_webhook_signature",
    }


def test_problem_type_uri_allowlist_and_parser() -> None:
    assert is_valid_problem_type_uri("about:blank") is True
    assert is_valid_problem_type_uri("https://paymos.io/docs/errors/codes#conflict") is True
    assert is_valid_problem_type_uri("https://evil.example/err") is False
    assert is_valid_problem_type_uri("http://paymos.io/docs/errors/codes") is False
    assert is_valid_problem_type_uri("https://paymos.io/docs/errors/codes?x=1") is False

    # Status mismatch fails closed
    bad = json.dumps({"type": "about:blank", "status": 404, "code": "not_found"})
    assert parse_problem_details(bad, http_status=500) is None
    # Non-standard JSON constant fails closed
    assert parse_problem_details('{"status":400,"detail":NaN}', http_status=400) is None


def test_linear_time_secret_redaction_and_header_sanitization() -> None:
    long_secret = "sk_" + "test_" + "z" * 24
    wh_secret = "whsec_demo_rot_99"
    v1_sig = "a" * 64
    sample = (
        f"Authorization: HMAC-SHA256 pk_test_key:AbCdEf== "
        f"secret={long_secret} wh={wh_secret} "
        f"encoded=sk%5Ftest%5F{'z' * 24} "
        f"sig=t=1700000000,v1={v1_sig} masked=pk_test_****."
    )
    redacted = redact_secrets(sample, secrets=(long_secret, wh_secret))
    assert long_secret not in redacted
    assert wh_secret not in redacted
    assert v1_sig not in redacted
    assert "AbCdEf==" not in redacted
    assert "pk_test_****." in redacted

    headers = sanitize_headers(
        {
            "Authorization": "HMAC-SHA256 pk_test_abc:sig",
            "X-Webhook-Signature": f"t=1700000000,v1={v1_sig}",
            "X-Trace-Id": f"trace-{wh_secret}\r\n",
        },
        secrets=(wh_secret,),
    )
    assert headers["authorization"] == REDACTED
    assert headers["x-webhook-signature"] == REDACTED
    assert wh_secret not in headers["x-trace-id"]
    assert "\r" not in headers["x-trace-id"]

    assert mask_api_key("pk_test_123456") == "pk_test_****"
    assert mask_api_key("rk_live_999999") == "rk_live_****"
    assert scrub_control_chars("ok\x1b[31mred\x1b[0m\r\nline") == "okred  line"


def test_retry_after_and_api_error_redaction() -> None:
    assert parse_retry_after_seconds({"Retry-After": "5"}, max_delay_seconds=30.0) == 5.0
    assert parse_retry_after_seconds({"Retry-After": "999999999999"}, max_delay_seconds=10.0) == 10.0
    assert parse_retry_after_seconds({"Retry-After": "invalid"}) is None

    err = PaymosApiError(
        409,
        json.dumps(
            {
                "type": "about:blank",
                "title": "Conflict",
                "status": 409,
                "detail": "Duplicate key sk_test_secret_leak",
                "code": "conflict",
            }
        ),
        {"Retry-After": "3", "Authorization": "HMAC-SHA256 pk_test_a:bbb"},
        secrets=("sk_test_secret_leak",),
    )
    assert err.status == 409
    assert err.code == "conflict"
    assert err.retry_after_seconds == 3
    assert "sk_test_secret_leak" not in str(err)
    assert err.headers["authorization"] == REDACTED
