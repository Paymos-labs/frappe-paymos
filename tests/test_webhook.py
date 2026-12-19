# SPDX-License-Identifier: MIT
"""Unit and security tests for ``paymos_payments.paymos.webhook``."""

from __future__ import annotations

import hmac
import json
from typing import Any

import pytest

from paymos_payments.paymos.catalog import MAX_WEBHOOK_BODY_BYTES, PROBLEM_CONTENT_TYPE
from paymos_payments.paymos.webhook import (
    EventDeduplicator,
    WebhookProcessor,
    build_webhook_signature_header,
    extract_signature_header,
    parse_webhook_signature_header,
    strict_json_loads,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)


def _sample_event_bytes(
    event_id: str = "evt_frappe_1",
    event_type: str = "invoice.paid",
    project_id: str | None = "prj_erp_1",
) -> bytes:
    data: dict[str, Any] = {"invoice_id": "inv_erp_1", "status": "paid", "is_test": True}
    if project_id is not None:
        data["project_id"] = project_id
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "version": 1,
            "occurred_at": 1700000000,
            "data": data,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def test_parse_webhook_header_rejects_malformed_variants() -> None:
    valid_sig = "a" * 64
    parsed = parse_webhook_signature_header(f"t=1700000000,v1={valid_sig}")
    assert parsed is not None
    assert parsed.timestamp == 1700000000
    assert parsed.signatures == (valid_sig,)

    for bad_header in (
        "",
        None,
        f" t=1700000000,v1={valid_sig}",
        f"t=1700000000, v1={valid_sig}",
        f"t=01700000000,v1={valid_sig}",
        f"t=0,v1={valid_sig}",
        f"t=-1,v1={valid_sig}",
        f"t=1700000000,t=1700000000,v1={valid_sig}",
        f"t=1700000000,v1={'A' * 64}",
        f"t=1700000000,v1={'a' * 63}",
        f"t=1700000000,v1={valid_sig},v1=short",
        f"t=1700000000,v1={valid_sig},foo=bar",
        f"t=1700000000,v1={valid_sig},",
        f"v1={valid_sig}",
        "t=1700000000",
        "t=1700000000," + ",".join(f"v1={valid_sig}" for _ in range(17)),
    ):
        assert parse_webhook_signature_header(bad_header) is None


def test_extract_signature_header_canonical_only_and_duplicate_rejection() -> None:
    sig = "t=1700000000,v1=" + ("a" * 64)
    assert extract_signature_header({"X-Webhook-Signature": sig}) == sig
    assert extract_signature_header({"x-webhook-signature": sig}) == sig
    # Rejects duplicate headers (mapping keys, multi-value lists, or tuple pairs)
    assert extract_signature_header({"X-Webhook-Signature": sig, "x-webhook-signature": sig}) is None
    assert extract_signature_header({"X-Webhook-Signature": [sig, sig]}) is None
    assert (
        extract_signature_header([("X-Webhook-Signature", sig), ("X-Webhook-Signature", sig)])
        is None
    )
    # Never accepts non-canonical header names
    assert extract_signature_header({"X-Signature": sig}) is None


def test_dual_v1_and_dual_secret_rotation_constant_time_no_early_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _sample_event_bytes()
    primary = "whsec_primary_rot_1"
    previous = "whsec_previous_rot_2"
    header = build_webhook_signature_header(primary, 1700000000, body, secondary_secret=previous)

    calls = 0
    real_compare = hmac.compare_digest

    def counting_compare(a: Any, b: Any) -> bool:
        nonlocal calls
        calls += 1
        return real_compare(a, b)

    monkeypatch.setattr("paymos_payments.paymos.webhook.hmac.compare_digest", counting_compare)

    # 2 secrets x 2 v1 signatures = MUST execute all 4 comparisons with zero early exit.
    res = verify_webhook_signature_detailed(
        body,
        header,
        (primary, previous),
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert res.valid is True
    assert calls == 4

    # Previous secret alone verifies during rotation
    assert verify_webhook_signature(
        body, header, previous, tolerance_seconds=300, now_seconds=1700000000
    )


def test_webhook_processor_uniform_401_framing_headers_and_1mib_bound() -> None:
    body = _sample_event_bytes()
    secret = "whsec_frappe_test"
    sig = build_webhook_signature_header(secret, 1700000000, body)
    processor = WebhookProcessor(clock=lambda: 1700000000)

    # Identical 401 RFC 9457 ProblemDetails whether secret is missing or signature mismatched
    body_missing, status_missing, hdrs_missing = processor.process_http_request(
        method="POST",
        headers={"X-Webhook-Signature": sig, "Content-Type": "application/json"},
        raw_body=body,
        secrets=None,
    )
    body_wrong, status_wrong, hdrs_wrong = processor.process_http_request(
        method="POST",
        headers={"X-Webhook-Signature": sig, "Content-Type": "application/json"},
        raw_body=body,
        secrets="whsec_different_secret",
    )
    assert status_missing == status_wrong == 401
    assert body_missing == body_wrong
    assert hdrs_missing["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert hdrs_missing["X-Content-Type-Options"] == "nosniff"
    assert hdrs_missing["Cache-Control"] == "no-store"

    # Method not allowed
    _, status_get, hdrs_get = processor.process_http_request(
        method="GET", headers={}, raw_body=b"", secrets=secret
    )
    assert status_get == 405
    assert hdrs_get["Allow"] == "POST"

    # CL + TE smuggling combination rejected (400 RFC 9457)
    _, status_smuggle, _ = processor.process_http_request(
        method="POST",
        headers={
            "Content-Length": str(len(body)),
            "Transfer-Encoding": "chunked",
            "X-Webhook-Signature": sig,
        },
        raw_body=body,
        secrets=secret,
    )
    assert status_smuggle == 400

    # Conflicting Content-Length rejected (400)
    _, status_cl, _ = processor.process_http_request(
        method="POST",
        headers={"Content-Length": ["10", "20"], "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
    )
    assert status_cl == 400

    # Non-JSON Content-Type rejected (415)
    _, status_ct, _ = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
    )
    assert status_ct == 415

    # Hard 1 MiB cap: 1_048_577 bytes -> 413 Payload Too Large
    oversized = b"x" * (MAX_WEBHOOK_BODY_BYTES + 1)
    _, status_big, hdrs_big = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=oversized,
        secrets=secret,
    )
    assert status_big == 413
    assert hdrs_big["Content-Type"] == PROBLEM_CONTENT_TYPE


def test_webhook_processor_releases_dedup_lock_on_hook_exception_and_enforces_project() -> None:
    body = _sample_event_bytes(event_id="evt_retry_lock", project_id="prj_erp_1")
    secret = "whsec_frappe_retry"
    sig = build_webhook_signature_header(secret, 1700000000, body)
    dedup = EventDeduplicator(max_entries=100)
    processor = WebhookProcessor(store=dedup, clock=lambda: 1700000000)

    # Project mismatch -> 403 RFC 9457
    _, status_proj, _ = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
        expected_project_id="prj_other",
        require_project_id=True,
    )
    assert status_proj == 403
    assert not dedup.contains("evt_retry_lock")

    # Downstream hook raises -> 500 RFC 9457 (no exception leak) AND lock released!
    def failing_hook(_event: dict[str, Any]) -> None:
        raise RuntimeError("sensitive_db_password_never_leak")

    err_body, err_status, err_hdrs = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
        expected_project_id="prj_erp_1",
        on_event=failing_hook,
    )
    assert err_status == 500
    assert err_hdrs["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert "sensitive_db_password_never_leak" not in err_body
    assert not dedup.contains("evt_retry_lock")

    # Retry succeeds and records event_id; third delivery returns duplicate
    seen: list[str] = []
    ok_body, ok_status, _ = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
        expected_project_id="prj_erp_1",
        on_event=lambda ev: seen.append(ev["event_id"]),
    )
    assert ok_status == 200
    assert json.loads(ok_body)["status"] == "accepted"
    assert seen == ["evt_retry_lock"]

    dup_body, dup_status, _ = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
        expected_project_id="prj_erp_1",
        on_event=lambda ev: seen.append(ev["event_id"]),
    )
    assert dup_status == 200
    assert json.loads(dup_body)["status"] == "duplicate"
    assert seen == ["evt_retry_lock"]


def test_strict_json_loads_rejects_duplicates_nan_and_deep_nesting() -> None:
    with pytest.raises(ValueError, match="Duplicate"):
        strict_json_loads('{"a":1,"a":2}')
    with pytest.raises(ValueError, match="constant"):
        strict_json_loads('{"a":NaN}')
    with pytest.raises(ValueError, match="depth"):
        strict_json_loads("[" * 70 + "]" * 70, max_depth=64)


def test_h4_all_five_rfc9112_framing_checks() -> None:
    body = _sample_event_bytes(event_id="evt_framing_1")
    secret = "whsec_framing_test"
    sig = build_webhook_signature_header(secret, 1700000000, body)
    processor = WebhookProcessor(clock=lambda: 1700000000)

    # 1. Single exact WSGI CONTENT_LENGTH="" placeholder normalizes cleanly -> 200
    _, status_empty_cl, _ = processor.process_http_request(
        method="POST",
        headers={
            "Content-Length": "",
            "Content-Type": "application/json",
            "X-Webhook-Signature": sig,
        },
        raw_body=body,
        secrets=secret,
    )
    assert status_empty_cl == 200

    # Whitespace-only or multi-value Content-Length placeholders still rejected -> 400
    for bad_cl_hdr in (
        {"Content-Length": "   ", "X-Webhook-Signature": sig},
        {"Content-Length": ["", ""], "X-Webhook-Signature": sig},
        {"Content-Length": [str(len(body)), ""], "X-Webhook-Signature": sig},
    ):
        _, st, _ = processor.process_http_request(
            method="POST", headers=bad_cl_hdr, raw_body=body, secrets=secret
        )
        assert st == 400

    # 2. Duplicate / comma-folded Content-Length rejected -> 400
    for dup_cl_hdr in (
        {"Content-Length": [str(len(body)), str(len(body))], "X-Webhook-Signature": sig},
        {"Content-Length": f"{len(body)}, {len(body)}", "X-Webhook-Signature": sig},
    ):
        _, st, _ = processor.process_http_request(
            method="POST", headers=dup_cl_hdr, raw_body=body, secrets=secret
        )
        assert st == 400

    # 3. Content-Length != len(raw_bytes) rejected -> 400
    _, st_mismatch, _ = processor.process_http_request(
        method="POST",
        headers={
            "Content-Length": str(len(body) + 5),
            "Content-Type": "application/json",
            "X-Webhook-Signature": sig,
        },
        raw_body=body,
        secrets=secret,
    )
    assert st_mismatch == 400

    # 4. Content-Type: duplicate/comma-folded -> 400; empty media type -> 415
    for dup_ct in (
        ["application/json", "application/json"],
        "application/json, text/plain",
    ):
        _, st, _ = processor.process_http_request(
            method="POST",
            headers={"Content-Type": dup_ct, "X-Webhook-Signature": sig},
            raw_body=body,
            secrets=secret,
        )
        assert st == 400
    for empty_ct in ("", "; charset=utf-8"):
        _, st, _ = processor.process_http_request(
            method="POST",
            headers={"Content-Type": empty_ct, "X-Webhook-Signature": sig},
            raw_body=body,
            secrets=secret,
        )
        assert st == 415

    # 5. Transfer-Encoding: single "chunked" accepted; duplicates/stacked rejected -> 400
    body2 = _sample_event_bytes(event_id="evt_framing_chunked")
    sig2 = build_webhook_signature_header(secret, 1700000000, body2)
    _, st_chunked_ok, _ = processor.process_http_request(
        method="POST",
        headers={
            "Transfer-Encoding": "chunked",
            "Content-Type": "application/json",
            "X-Webhook-Signature": sig2,
        },
        raw_body=body2,
        secrets=secret,
    )
    assert st_chunked_ok == 200
    for bad_te in ("chunked, chunked", "gzip, chunked", ["chunked", "chunked"]):
        _, st, _ = processor.process_http_request(
            method="POST",
            headers={"Transfer-Encoding": bad_te, "X-Webhook-Signature": sig2},
            raw_body=body2,
            secrets=secret,
        )
        assert st == 400


def test_h5_project_isolation_allows_merchant_withdrawals_but_guards_scoped_and_refunds() -> None:
    secret = "whsec_proj_scope"
    processor = WebhookProcessor(clock=lambda: 1700000000)

    def _send(payload: dict[str, Any]) -> tuple[str, int, dict[str, str]]:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        sig = build_webhook_signature_header(secret, 1700000000, raw)
        return processor.process_http_request(
            method="POST",
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
            raw_body=raw,
            secrets=secret,
            expected_project_id="prj_erp_1",
            require_project_id=True,
        )

    # Ordinary merchant-level withdrawal.* without project_id -> ALLOWED (200)
    _, st_wdr, _ = _send(
        {
            "event_id": "evt_wdr_merchant_1",
            "event_type": "withdrawal.completed",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"withdrawal_id": "wdr_1", "status": "completed", "amount": "10.00"},
        }
    )
    assert st_wdr == 200

    # Refund withdrawal.completed without project_id -> REJECTED (403)
    _, st_ref_missing, _ = _send(
        {
            "event_id": "evt_ref_missing_proj",
            "event_type": "withdrawal.completed",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"withdrawal_id": "wdr_2", "type": "refund", "invoice_id": "inv_1"},
        }
    )
    assert st_ref_missing == 403

    # invoice.* without project_id -> REJECTED (403)
    _, st_inv_missing, _ = _send(
        {
            "event_id": "evt_inv_missing_proj",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"invoice_id": "inv_1", "status": "paid"},
        }
    )
    assert st_inv_missing == 403

    # Any event with mismatched project_id -> REJECTED (403)
    _, st_wdr_wrong, _ = _send(
        {
            "event_id": "evt_wdr_wrong_proj",
            "event_type": "withdrawal.completed",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"withdrawal_id": "wdr_3", "project_id": "prj_other"},
        }
    )
    assert st_wdr_wrong == 403


def test_m3_event_id_and_event_type_reject_whitespace_and_controls_and_c3_disabled() -> None:
    secret = "whsec_m3_c3"
    processor = WebhookProcessor(clock=lambda: 1700000000)

    # M-3: whitespace or control chars in event_id / event_type -> 400 invalid_payload
    for bad_ev in (
        {"event_id": " evt_1", "event_type": "invoice.paid"},
        {"event_id": "evt_1\n", "event_type": "invoice.paid"},
        {"event_id": "evt_1", "event_type": "invoice.paid "},
        {"event_id": "evt_1", "event_type": "invoice.\x00paid"},
    ):
        raw = json.dumps(
            {**bad_ev, "version": 1, "occurred_at": 1700000000, "data": {}},
            separators=(",", ":"),
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, 1700000000, raw)
        _, st, _ = processor.process_http_request(
            method="POST",
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
            raw_body=raw,
            secrets=secret,
        )
        assert st == 400

    # C-3: enabled=False emits 401 on bad sig (zero oracle) and 503 on valid sig without claiming
    body = _sample_event_bytes(event_id="evt_disabled_1")
    sig = build_webhook_signature_header(secret, 1700000000, body)
    _, st_bad, _ = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets="whsec_other",
        enabled=False,
    )
    assert st_bad == 401

    fired: list[Any] = []
    err_body, st_off, err_hdrs = processor.process_http_request(
        method="POST",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        raw_body=body,
        secrets=secret,
        enabled=False,
        on_event=fired.append,
    )
    assert st_off == 503
    assert err_hdrs["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert json.loads(err_body)["code"] == "integration_disabled"
    assert fired == []
    assert not processor.store.contains("evt_disabled_1")
