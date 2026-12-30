# SPDX-License-Identifier: MIT
"""Integration tests for Frappe ``api.py`` and DocType controllers (mocked Frappe runtime)."""

from __future__ import annotations

import json
import time
import types
from typing import Any

import pytest

from paymos_payments import api as paymos_api
from paymos_payments.paymos.catalog import MAX_WEBHOOK_BODY_BYTES, PROBLEM_CONTENT_TYPE
from paymos_payments.paymos.problem import PaymosConfigurationError
from paymos_payments.paymos.webhook import build_webhook_signature_header
from paymos_payments.paymos_payments.doctype.paymos_settings.paymos_settings import PaymosSettings
from paymos_payments.paymos_payments.doctype.paymos_webhook_event.paymos_webhook_event import (
    PaymosWebhookEvent,
)


class _DuplicateEntryError(Exception):
    pass


class _FakeHeaders:
    """Werkzeug-like multi-header container preserving duplicate header names."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = list(pairs)

    def to_wsgi_list(self) -> list[tuple[str, str]]:
        return list(self._pairs)


class _FakeRequest:
    def __init__(
        self,
        *,
        method: str = "POST",
        headers: Any = None,
        raw_body: bytes = b"",
        content_length: int | None = None,
    ) -> None:
        self.method = method
        self.headers = headers if headers is not None else {}
        self._raw_body = raw_body
        self.content_length = content_length
        self.get_data_calls: list[dict[str, Any]] = []

    def get_data(self, cache: bool = True, as_text: bool = False) -> bytes | str:
        self.get_data_calls.append({"cache": cache, "as_text": as_text})
        if as_text:
            return self._raw_body.decode("utf-8")
        return self._raw_body


class _FakeSettingsDoc(PaymosSettings):
    def __init__(self, values: dict[str, Any], passwords: dict[str, str]) -> None:
        super().__init__(values)
        self._passwords = dict(passwords)
        self.get_password_calls: list[str] = []

    def get_password(self, fieldname: str, raise_exception: bool = True) -> str | None:
        self.get_password_calls.append(fieldname)
        val = self._passwords.get(fieldname)
        if not val and raise_exception:
            raise ValueError(f"Missing password {fieldname}")
        return val


class _FakeDB:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}
        self.commits = 0
        self.rollbacks = 0
        self.savepoints: list[str] = []
        self.released_savepoints: list[str] = []
        self.savepoint_rollbacks: list[str] = []

    def savepoint(self, name: str) -> None:
        self.savepoints.append(name)

    def release_savepoint(self, name: str) -> None:
        self.released_savepoints.append(name)

    def commit(self) -> None:
        self.commits += 1

    def rollback(self, save_point: str | None = None) -> None:
        self.rollbacks += 1
        if save_point is not None:
            self.savepoint_rollbacks.append(save_point)

    def set_value(self, doctype: str, name: str, field: str, value: Any) -> None:
        assert doctype == "Paymos Webhook Event"
        self.rows[name][field] = value


class _FakeFrappe:
    DuplicateEntryError = _DuplicateEntryError

    def __init__(
        self,
        *,
        settings: _FakeSettingsDoc,
        request: Any = None,
        hooks: dict[str, list[str]] | None = None,
        hook_callables: dict[str, Any] | None = None,
        is_system_manager: bool = True,
        insert_exception: BaseException | None = None,
    ) -> None:
        self._settings = settings
        self.request = request
        self._hooks = hooks or {}
        self._hook_callables = hook_callables or {}
        self.is_system_manager = is_system_manager
        self._insert_exception = insert_exception
        self.db = _FakeDB()
        self.local = types.SimpleNamespace(message_log=[])
        self.only_for_calls: list[str] = []
        self.logged_errors: list[dict[str, str]] = []
        self.delete_doc_calls: list[dict[str, Any]] = []

    def only_for(self, role: str) -> None:
        self.only_for_calls.append(role)
        if not self.is_system_manager or role != "System Manager":
            raise PermissionError("User lacks System Manager role.")

    def get_single(self, doctype: str) -> _FakeSettingsDoc:
        assert doctype == "Paymos Settings"
        return self._settings

    def get_doc(self, payload: dict[str, Any]) -> Any:
        db = self.db
        local = self.local
        forced_exc = self._insert_exception

        class _DocHandle:
            def insert(self, ignore_permissions: bool = False) -> None:
                assert ignore_permissions is True
                if forced_exc is not None:
                    local.message_log.append("spurious db_insert message")
                    raise forced_exc
                event_id = payload["event_id"]
                if event_id in db.rows:
                    local.message_log.append(f"Duplicate entry {event_id}")
                    raise _DuplicateEntryError(f"Duplicate {event_id}")
                db.rows[event_id] = dict(payload)

        return _DocHandle()

    def delete_doc(
        self,
        doctype: str,
        name: str,
        ignore_permissions: bool = False,
        ignore_missing: bool = False,
        force: bool = False,
        delete_permanently: bool = False,
    ) -> None:
        assert doctype == "Paymos Webhook Event"
        assert ignore_permissions is True
        self.delete_doc_calls.append(
            {
                "doctype": doctype,
                "name": name,
                "force": force,
                "delete_permanently": delete_permanently,
            }
        )
        if name in self.db.rows:
            del self.db.rows[name]
        elif not ignore_missing:
            raise KeyError(name)

    def get_hooks(self, name: str) -> list[str]:
        return list(self._hooks.get(name, []))

    def get_attr(self, dotted_path: str) -> Any:
        return self._hook_callables[dotted_path]

    def log_error(self, title: str = "", message: str = "") -> None:
        self.logged_errors.append({"title": title, "message": message})


def _make_signed_event(
    secret: str,
    *,
    event_id: str = "evt_frappe_100",
    event_type: str = "invoice.paid",
    project_id: str = "prj_frappe_1",
    now: int | None = None,
    secondary_secret: str | None = None,
) -> tuple[bytes, str]:
    ts = int(time.time()) if now is None else now
    raw = json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "version": 1,
            "occurred_at": ts,
            "data": {
                "invoice_id": "inv_frappe_100",
                "project_id": project_id,
                "status": "paid",
                "is_test": True,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")
    header = build_webhook_signature_header(secret, ts, raw, secondary_secret=secondary_secret)
    return raw, header


def test_handle_webhook_reads_raw_bytes_verifies_rotates_dedups_and_emits_hooks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = "whsec_primary_frappe"
    previous = "whsec_previous_frappe"
    raw_body, sig_header = _make_signed_event(previous, event_id="evt_rot_01")

    settings = _FakeSettingsDoc(
        values={
            "enabled": 1,
            "project_id": "prj_frappe_1",
            "require_project_id_match": 1,
            "webhook_tolerance_seconds": 300,
            # Plaintext attribute MUST be masked/ignored; only get_password() is read.
            "webhook_secret": "********",
            "previous_webhook_secret": "********",
        },
        passwords={
            "webhook_secret": primary,
            "previous_webhook_secret": previous,
        },
    )
    received: list[dict[str, Any]] = []
    req = _FakeRequest(
        method="POST",
        headers=_FakeHeaders(
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("X-Webhook-Signature", sig_header),
            ]
        ),
        raw_body=raw_body,
    )
    fake_frappe = _FakeFrappe(
        settings=settings,
        request=req,
        hooks={"paymos_webhook_received": ["erp_custom.billing.on_paymos"]},
        hook_callables={"erp_custom.billing.on_paymos": received.append},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake_frappe)

    # First delivery accepted & persisted as Processed
    resp = paymos_api.handle_webhook()
    assert resp.status_code == 200
    assert resp.get_json() == {
        "status": "accepted",
        "event_id": "evt_rot_01",
        "event_type": "invoice.paid",
    }
    assert req.get_data_calls == [{"cache": False, "as_text": False}]
    assert "webhook_secret" in settings.get_password_calls
    assert "previous_webhook_secret" in settings.get_password_calls
    assert fake_frappe.db.rows["evt_rot_01"]["status"] == "Processed"
    assert len(received) == 1
    assert received[0]["event_id"] == "evt_rot_01"

    # Second identical delivery -> 200 duplicate without re-firing hook
    resp_dup = paymos_api.handle_webhook()
    assert resp_dup.status_code == 200
    assert resp_dup.get_json()["status"] == "duplicate"
    assert len(received) == 1


def test_handle_webhook_releases_db_claim_on_hook_exception_and_allows_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "whsec_hook_fail_retry"
    raw_body, sig_header = _make_signed_event(secret, event_id="evt_rollback_01")
    settings = _FakeSettingsDoc(
        values={"enabled": 1, "project_id": "prj_frappe_1", "require_project_id_match": 1},
        passwords={"webhook_secret": secret},
    )

    attempts = {"count": 0}

    def flaky_hook(event: dict[str, Any]) -> None:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("DB_DEADLOCK_SECRET_DETAIL_999")

    req = _FakeRequest(
        method="POST",
        headers=_FakeHeaders(
            [("Content-Type", "application/json"), ("X-Webhook-Signature", sig_header)]
        ),
        raw_body=raw_body,
    )
    fake_frappe = _FakeFrappe(
        settings=settings,
        request=req,
        hooks={"paymos_webhook_received": ["erp_custom.billing.flaky"]},
        hook_callables={"erp_custom.billing.flaky": flaky_hook},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake_frappe)

    # First attempt fails inside hook -> 500 RFC 9457 (zero exception leak), DB rolled back & claim deleted
    resp_err = paymos_api.handle_webhook()
    assert resp_err.status_code == 500
    assert resp_err.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp_err.headers["X-Content-Type-Options"] == "nosniff"
    assert resp_err.headers["Cache-Control"] == "no-store"
    body_text = resp_err.get_data(as_text=True)
    assert "DB_DEADLOCK_SECRET_DETAIL_999" not in body_text
    assert resp_err.get_json()["code"] == "webhook_handler_error"
    assert "evt_rollback_01" not in fake_frappe.db.rows
    assert fake_frappe.db.rollbacks == 1
    # M-1: permanent delete avoids Deleted Document bloat
    assert fake_frappe.delete_doc_calls[-1]["force"] is True
    assert fake_frappe.delete_doc_calls[-1]["delete_permanently"] is True

    # Retry succeeds and commits Processed
    resp_ok = paymos_api.handle_webhook()
    assert resp_ok.status_code == 200
    assert resp_ok.get_json()["status"] == "accepted"
    assert fake_frappe.db.rows["evt_rollback_01"]["status"] == "Processed"


def test_handle_webhook_enforces_1mib_bound_duplicate_headers_and_werkzeug_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "whsec_bounds_test"
    settings = _FakeSettingsDoc(values={"enabled": 1}, passwords={"webhook_secret": secret})

    # Verify Werkzeug Response branch when werkzeug.wrappers.Response is present
    class _FakeWerkzeugResponse:
        def __init__(self, response: str, status: int, headers: dict[str, str]) -> None:
            self.response = response
            self.status_code = status
            self.headers = dict(headers)

    monkeypatch.setattr(paymos_api, "WerkzeugResponse", _FakeWerkzeugResponse)

    # 1. Oversized > 1 MiB body rejected with 413 RFC 9457
    big_req = _FakeRequest(
        method="POST",
        headers=_FakeHeaders([("Content-Type", "application/json")]),
        raw_body=b"a" * (MAX_WEBHOOK_BODY_BYTES + 1),
    )
    monkeypatch.setattr(paymos_api, "frappe", _FakeFrappe(settings=settings, request=big_req))
    resp_big = paymos_api.handle_webhook()
    assert isinstance(resp_big, _FakeWerkzeugResponse)
    assert resp_big.status_code == 413
    assert resp_big.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp_big.headers["X-Content-Type-Options"] == "nosniff"
    assert resp_big.headers["Cache-Control"] == "no-store"

    # 2. Duplicate X-Webhook-Signature header via Werkzeug multi-header -> uniform 401 RFC 9457
    raw_body, sig = _make_signed_event(secret, event_id="evt_dup_hdr")
    dup_sig_req = _FakeRequest(
        method="POST",
        headers=_FakeHeaders(
            [
                ("Content-Type", "application/json"),
                ("X-Webhook-Signature", sig),
                ("X-Webhook-Signature", sig),
            ]
        ),
        raw_body=raw_body,
    )
    monkeypatch.setattr(paymos_api, "frappe", _FakeFrappe(settings=settings, request=dup_sig_req))
    resp_dup_hdr = paymos_api.handle_webhook()
    assert resp_dup_hdr.status_code == 401
    assert json.loads(resp_dup_hdr.response)["code"] == "invalid_webhook_signature"


def test_admin_endpoints_enforce_system_manager_rbac_and_zero_secret_disclosure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_val = "sk_test_admin_secret_99"
    payout_secret = "sk_test_payout_secret_88"
    settings = _FakeSettingsDoc(
        values={
            "enabled": 1,
            "project_id": "prj_erp_1",
            "default_currency": "USD",
            "api_key": "pk_test_erp_key",
            "payout_api_key": "rk_test_erp_key",
            "api_secret": "********",
            "payout_api_secret": "********",
        },
        passwords={
            "api_secret": secret_val,
            "payout_api_secret": payout_secret,
            "webhook_secret": "whsec_erp_99",
        },
    )

    # Non-System Manager MUST be rejected with 403 RFC 9457 on EVERY admin endpoint
    unpriv_frappe = _FakeFrappe(settings=settings, is_system_manager=False)
    monkeypatch.setattr(paymos_api, "frappe", unpriv_frappe)

    for call in (
        lambda: paymos_api.test_connection(),
        lambda: paymos_api.create_payment_invoice(
            amount="10.00", currency="USD", external_order_id="SINV-1"
        ),
        lambda: paymos_api.get_payment_invoice("inv_1"),
        lambda: paymos_api.cancel_payment_invoice("inv_1", "Cancelled"),
        lambda: paymos_api.confirm_invoice_payment("inv_1", "USDT", "TRC20"),
        lambda: paymos_api.get_merchant_balances(),
        lambda: paymos_api.cancel_payout_withdrawal("wdr_1", "Hold"),
    ):
        resp = call()
        assert resp.status_code == 403
        assert resp.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
        assert resp.get_json()["code"] == "forbidden"

    # System Manager succeeds with mocked PaymosClient and never leaks secrets
    admin_frappe = _FakeFrappe(settings=settings, is_system_manager=True)
    monkeypatch.setattr(paymos_api, "frappe", admin_frappe)

    class _StubClient:
        environment = "test"
        has_credentials = True
        is_sandbox = True

        def get_time(self, *, authenticated: bool = False) -> dict[str, Any]:
            return {"server_time": 1700000000}

        def list_invoices(self, *, limit: int = 1) -> dict[str, Any]:
            return {"items": []}

        def create_invoice(self, **kwargs: Any) -> dict[str, Any]:
            return {
                "invoice_id": "inv_erp_42",
                "project_id": kwargs["project_id"],
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://checkout.paymos.io/invoice/inv_erp_42",
                "order": {
                    "external_id": kwargs["external_order_id"],
                    "amount": kwargs["amount"],
                    "currency": kwargs["currency"],
                },
                "created_at": 1700000000,
                "updated_at": 1700000000,
            }

        def get_balances(self) -> list[dict[str, Any]]:
            return [{"currency": "USDT", "available": "100.00"}]

    monkeypatch.setattr(
        paymos_api, "_build_client_from_settings", lambda *_a, **_kw: _StubClient()
    )

    conn = paymos_api.test_connection()
    assert conn["ok"] is True
    assert conn["api_base_url"] == "https://api.paymos.io"
    assert conn["auth_verified"] is True
    assert conn["api_key_masked"] == "pk_test_****"
    serialized_conn = json.dumps(conn)
    assert secret_val not in serialized_conn
    assert payout_secret not in serialized_conn
    assert "whsec_erp_99" not in serialized_conn

    created = paymos_api.create_payment_invoice(
        amount="47.00",
        currency="USD",
        external_order_id="ACC-SINV-2026-00001",
        products='[{"title":"Pro Plan","quantity":1,"unit_amount":"47.00"}]',
    )
    assert created["invoice_id"] == "inv_erp_42"
    assert created["payment_url"] == "https://checkout.paymos.io/invoice/inv_erp_42"

    bal = paymos_api.get_merchant_balances()
    assert bal["balances"] == [{"currency": "USDT", "available": "100.00"}]

    # Invalid JPY decimal amount rejected cleanly with 400 RFC 9457
    bad_inv = paymos_api.create_payment_invoice(
        amount="100.50", currency="JPY", external_order_id="SINV-JPY"
    )
    assert bad_inv.status_code == 400
    assert bad_inv.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert bad_inv.get_json()["code"] == "validation_failed"


def test_doctype_controllers_validate_strictly(monkeypatch: pytest.MonkeyPatch) -> None:
    valid_settings = _FakeSettingsDoc(
        values={
            "enabled": 1,
            "project_id": "prj_valid_1",
            "default_currency": "USD",
            "default_network": "TRC20",
            "customer_fee_percent": 50,
            "api_key": "pk_test_abc",
            "payout_api_key": "rk_test_xyz",
            "webhook_tolerance_seconds": 300,
            "request_timeout_seconds": 20,
        },
        passwords={
            "api_secret": "sk_test_abc",
            "payout_api_secret": "sk_test_xyz",
            "webhook_secret": "whsec_valid_1",
            "previous_webhook_secret": "whsec_valid_2",
        },
    )
    valid_settings.validate()
    summary = valid_settings.as_safe_summary()
    assert summary["api_key_masked"] == "pk_test_****"
    assert summary["has_api_secret"] is True
    assert "sk_test_abc" not in json.dumps(summary)

    # Reject mismatched api_key/api_secret environments
    mismatched = _FakeSettingsDoc(
        values={"api_key": "pk_test_abc"},
        passwords={"api_secret": "sk_live_mismatch"},
    )
    with pytest.raises(PaymosConfigurationError):
        mismatched.validate()

    # Reject payout key placed in Payment API Key field
    wrong_role = _FakeSettingsDoc(values={"api_key": "rk_test_wrong"}, passwords={})
    with pytest.raises(PaymosConfigurationError):
        wrong_role.validate()

    # Reject API secret placed in webhook_secret field
    wrong_wh = _FakeSettingsDoc(values={}, passwords={"webhook_secret": "sk_test_wrong"})
    with pytest.raises(PaymosConfigurationError):
        wrong_wh.validate()

    # PaymosWebhookEvent controller validation
    ev = PaymosWebhookEvent({"event_id": "evt_1", "event_type": "invoice.paid", "status": "Processed"})
    ev.validate()
    bad_ev = PaymosWebhookEvent({"event_id": "evt_1", "event_type": "invoice.paid", "status": "Bad"})
    with pytest.raises(ValueError):
        bad_ev.validate()

    # Whitelist metadata preserved on public & admin handlers
    assert paymos_api.handle_webhook.whitelisted is True
    assert paymos_api.handle_webhook.allow_guest is True
    assert paymos_api.handle_webhook.allowed_http_methods == ("POST",)
    assert paymos_api.test_connection.allow_guest is False
    assert paymos_api.create_payment_invoice.allow_guest is False

    # Standalone fallback when frappe is None returns clean 400 RFC 9457 (never traceback)
    _ = types.SimpleNamespace()
    monkeypatch.setattr(paymos_api, "frappe", None)
    standalone_resp = paymos_api.handle_webhook()
    assert standalone_resp.status_code == 400
    assert standalone_resp.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert standalone_resp.get_json()["code"] == "invalid_request_body"

    # L-1: invalid api_secret / payout_api_secret rejected even when corresponding key is blank
    bad_api_sec = _FakeSettingsDoc(values={}, passwords={"api_secret": "whsec_not_api_secret"})
    with pytest.raises(PaymosConfigurationError):
        bad_api_sec.validate()
    bad_payout_sec = _FakeSettingsDoc(values={}, passwords={"payout_api_secret": "bad_secret"})
    with pytest.raises(PaymosConfigurationError):
        bad_payout_sec.validate()


def test_c1_bounded_stream_and_cached_data_body_reading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "whsec_stream_c1"
    raw_body, sig = _make_signed_event(secret, event_id="evt_stream_ok")
    settings = _FakeSettingsDoc(
        values={"enabled": 1, "project_id": "prj_frappe_1"},
        passwords={"webhook_secret": secret},
    )

    # 1. _cached_data path reads buffered bytes without touching stream or get_data
    class _CachedReq:
        method = "POST"
        content_length = len(raw_body)
        headers = _FakeHeaders(
            [("Content-Type", "application/json"), ("X-Webhook-Signature", sig)]
        )
        _cached_data = raw_body

        def get_data(self, **_kw: Any) -> bytes:
            raise AssertionError("get_data must not be called when _cached_data is present")

    monkeypatch.setattr(paymos_api, "frappe", _FakeFrappe(settings=settings, request=_CachedReq()))
    resp_cached = paymos_api.handle_webhook()
    assert resp_cached.status_code == 200
    assert resp_cached.get_json()["status"] == "accepted"

    # Oversized _cached_data -> 413
    class _BigCachedReq:
        method = "POST"
        content_length = None
        headers = _FakeHeaders([("Content-Type", "application/json")])
        _cached_data = b"x" * (MAX_WEBHOOK_BODY_BYTES + 1)

    monkeypatch.setattr(paymos_api, "frappe", _FakeFrappe(settings=settings, request=_BigCachedReq()))
    assert paymos_api.handle_webhook().status_code == 413

    # 2. Chunked request.stream > 1 MiB aborts early without reading entire 5 MiB stream
    class _CountingStream:
        def __init__(self, total_bytes: int) -> None:
            self._remaining = total_bytes
            self.bytes_read = 0

        def read(self, n: int = -1) -> bytes:
            if self._remaining <= 0:
                return b""
            take = self._remaining if n < 0 else min(n, self._remaining)
            self._remaining -= take
            self.bytes_read += take
            return b"a" * take

    huge_stream = _CountingStream(5 * 1024 * 1024)

    class _ChunkedStreamReq:
        method = "POST"
        content_length = None
        headers = _FakeHeaders(
            [("Transfer-Encoding", "chunked"), ("Content-Type", "application/json")]
        )
        stream = huge_stream

        def get_data(self, **_kw: Any) -> bytes:
            raise AssertionError("unbounded get_data must never be called when stream exists")

    monkeypatch.setattr(
        paymos_api, "frappe", _FakeFrappe(settings=settings, request=_ChunkedStreamReq())
    )
    resp_huge = paymos_api.handle_webhook()
    assert resp_huge.status_code == 413
    assert resp_huge.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    # Stopped immediately once total > 1 MiB (never drained the 5 MiB stream)
    assert huge_stream.bytes_read == MAX_WEBHOOK_BODY_BYTES + 1


def test_c2_savepoint_rollback_message_log_cleanup_and_strict_integrity_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "whsec_savepoint_c2"
    raw_body, sig = _make_signed_event(secret, event_id="evt_sp_1")
    settings = _FakeSettingsDoc(
        values={"enabled": 1, "project_id": "prj_frappe_1"},
        passwords={"webhook_secret": secret},
    )

    def _req() -> _FakeRequest:
        return _FakeRequest(
            method="POST",
            headers=_FakeHeaders(
                [("Content-Type", "application/json"), ("X-Webhook-Signature", sig)]
            ),
            raw_body=raw_body,
        )

    # 1. Duplicate triggers savepoint rollback + clears spurious message_log
    fake = _FakeFrappe(settings=settings, request=_req())
    monkeypatch.setattr(paymos_api, "frappe", fake)
    assert paymos_api.handle_webhook().status_code == 200
    assert len(fake.db.savepoints) == 1
    assert len(fake.db.released_savepoints) == 1

    dup_resp = paymos_api.handle_webhook()
    assert dup_resp.status_code == 200
    assert dup_resp.get_json()["status"] == "duplicate"
    assert len(fake.db.savepoint_rollbacks) == 1
    assert fake.local.message_log == []

    # 2. Postgres unique violation (pgcode == "23505") -> 200 duplicate + savepoint rollback
    class _PgUniqueError(Exception):
        pgcode = "23505"

    fake_pg = _FakeFrappe(settings=settings, request=_req(), insert_exception=_PgUniqueError())
    monkeypatch.setattr(paymos_api, "frappe", fake_pg)
    pg_resp = paymos_api.handle_webhook()
    assert pg_resp.status_code == 200
    assert pg_resp.get_json()["status"] == "duplicate"
    assert len(fake_pg.db.savepoint_rollbacks) == 1

    # 3. Non-duplicate IntegrityError (NOT NULL / FK, no 1062/23505) -> 500 (NEVER 200 duplicate!)
    class IntegrityError(Exception):
        pass

    fake_ie = _FakeFrappe(
        settings=settings,
        request=_req(),
        insert_exception=IntegrityError("NOT NULL constraint failed"),
    )
    monkeypatch.setattr(paymos_api, "frappe", fake_ie)
    ie_resp = paymos_api.handle_webhook()
    assert ie_resp.status_code == 500
    assert ie_resp.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert "NOT NULL" not in ie_resp.get_data(as_text=True)
    assert len(fake_ie.db.savepoint_rollbacks) == 1


def test_c3_enabled_kill_switch_and_h1_m4_l2_l3_admin_hardening(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "whsec_kill_c3"
    raw_body, sig = _make_signed_event(secret, event_id="evt_kill_01")
    disabled_settings = _FakeSettingsDoc(
        values={
            "enabled": 0,
            "project_id": "prj_frappe_1",
            "default_currency": "USD",
            "default_network": "TRC20",
            "api_key": "pk_test_erp",
            "payout_api_key": "rk_test_erp",
        },
        passwords={
            "api_secret": "sk_test_erp",
            "payout_api_secret": "sk_test_erp",
            "webhook_secret": secret,
        },
    )

    # C-3 Webhook: bad sig while disabled -> STILL 401 (zero enabled oracle!)
    bad_req = _FakeRequest(
        method="POST",
        headers=_FakeHeaders(
            [
                ("Content-Type", "application/json"),
                ("X-Webhook-Signature", "t=1700000000,v1=" + ("0" * 64)),
            ]
        ),
        raw_body=raw_body,
    )
    monkeypatch.setattr(
        paymos_api, "frappe", _FakeFrappe(settings=disabled_settings, request=bad_req)
    )
    assert paymos_api.handle_webhook().status_code == 401

    # C-3 Webhook: valid sig while disabled -> 503 integration_disabled, zero DB claims, zero hooks
    fired: list[Any] = []
    good_req = _FakeRequest(
        method="POST",
        headers=_FakeHeaders(
            [("Content-Type", "application/json"), ("X-Webhook-Signature", sig)]
        ),
        raw_body=raw_body,
    )
    fake_off = _FakeFrappe(
        settings=disabled_settings,
        request=good_req,
        hooks={"paymos_webhook_received": ["app.h"]},
        hook_callables={"app.h": fired.append},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake_off)
    off_resp = paymos_api.handle_webhook()
    assert off_resp.status_code == 503
    assert off_resp.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert off_resp.get_json()["code"] == "integration_disabled"
    assert fake_off.db.rows == {}
    assert fired == []

    # C-3 Admin helpers: operational endpoints return 503 while disabled
    for call in (
        lambda: paymos_api.create_payment_invoice(
            amount="10.00", currency="USD", external_order_id="SINV-OFF"
        ),
        lambda: paymos_api.get_payment_invoice("inv_1"),
        lambda: paymos_api.cancel_payment_invoice("inv_1", "reason"),
        lambda: paymos_api.confirm_invoice_payment("inv_1", "USDT", "TRC20"),
        lambda: paymos_api.get_merchant_balances(),
        lambda: paymos_api.cancel_payout_withdrawal("wdr_1", "reason"),
    ):
        r = call()
        assert r.status_code == 503
        assert r.get_json()["code"] == "integration_disabled"

    # C-3 + M-4: test_connection() STILL works when disabled and parses string verify_auth="0"/"false"
    list_calls = {"count": 0}

    class _ConnStub:
        environment = "test"
        has_credentials = True
        is_sandbox = True

        def get_time(self, *, authenticated: bool = False) -> dict[str, Any]:
            return {"server_time": 1700000000}

        def list_invoices(self, *, limit: int = 1) -> dict[str, Any]:
            list_calls["count"] += 1
            return {"items": []}

    monkeypatch.setattr(
        paymos_api, "_build_client_from_settings", lambda *_a, **_kw: _ConnStub()
    )
    r_no_auth = paymos_api.test_connection(verify_auth="0")
    assert r_no_auth["ok"] is True
    assert r_no_auth["enabled"] is False
    assert r_no_auth["auth_verified"] is False
    assert list_calls["count"] == 0

    assert paymos_api.test_connection(verify_auth="false")["auth_verified"] is False
    assert paymos_api.test_connection(verify_auth="1")["auth_verified"] is True
    assert list_calls["count"] == 1
    assert paymos_api.test_connection(verify_auth="invalid").status_code == 400

    # H-1 + L-2: fiat rejects explicit network, skips default_network; crypto inherits default_network;
    # non-ASCII Unicode digits rejected in customer_fee_percent
    disabled_settings.enabled = 1
    captured_create_kwargs: list[dict[str, Any]] = []

    class _CreateStub:
        is_sandbox = True

        def create_invoice(self, **kwargs: Any) -> dict[str, Any]:
            captured_create_kwargs.append(kwargs)
            return {
                "invoice_id": "inv_h1",
                "project_id": kwargs["project_id"],
                "status": "awaiting_client",
                "payment_url": "https://checkout.paymos.io/invoice/inv_h1",
            }

    monkeypatch.setattr(
        paymos_api, "_build_client_from_settings", lambda *_a, **_kw: _CreateStub()
    )
    # Explicit fiat + network -> 400
    assert (
        paymos_api.create_payment_invoice(
            amount="10.00", currency="USD", external_order_id="SINV-1", network="TRC20"
        ).status_code
        == 400
    )
    # Fiat without network -> does NOT inherit default_network="TRC20"
    res_fiat = paymos_api.create_payment_invoice(
        amount="10.00", currency="USD", external_order_id="SINV-2"
    )
    assert res_fiat["invoice_id"] == "inv_h1"
    assert captured_create_kwargs[-1]["network"] is None
    # Crypto without network -> inherits default_network="TRC20"
    res_crypto = paymos_api.create_payment_invoice(
        amount="10.00", currency="USDT", external_order_id="SINV-3"
    )
    assert res_crypto["invoice_id"] == "inv_h1"
    assert captured_create_kwargs[-1]["network"] == "TRC20"
    # L-2: non-ASCII Arabic-Indic digits rejected -> 400
    assert (
        paymos_api.create_payment_invoice(
            amount="10.00",
            currency="USD",
            external_order_id="SINV-4",
            customer_fee_percent="\u0665\u0660",
        ).status_code
        == 400
    )

    # L-3: process_webhook_request reuses module-level _DEFAULT_WEBHOOK_PROCESSOR
    assert paymos_api._DEFAULT_WEBHOOK_PROCESSOR.max_body_bytes == MAX_WEBHOOK_BODY_BYTES


def test_l5_real_werkzeug_request_and_response(monkeypatch: pytest.MonkeyPatch) -> None:
    werkzeug_test = pytest.importorskip("werkzeug.test")
    werkzeug_wrappers = pytest.importorskip("werkzeug.wrappers")

    secret = "whsec_real_werkzeug"
    raw_body, sig = _make_signed_event(secret, event_id="evt_werkzeug_01")
    settings = _FakeSettingsDoc(
        values={"enabled": 1, "project_id": "prj_frappe_1", "require_project_id_match": 1},
        passwords={"webhook_secret": secret},
    )
    builder = werkzeug_test.EnvironBuilder(
        path="/api/method/paymos_payments.api.handle_webhook",
        method="POST",
        data=raw_body,
        content_type="application/json",
        headers={"X-Webhook-Signature": sig},
    )
    real_req = werkzeug_wrappers.Request(builder.get_environ())
    received: list[dict[str, Any]] = []
    fake = _FakeFrappe(
        settings=settings,
        request=real_req,
        hooks={"paymos_webhook_received": ["erp.on_wh"]},
        hook_callables={"erp.on_wh": received.append},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake)
    monkeypatch.setattr(paymos_api, "WerkzeugResponse", werkzeug_wrappers.Response)

    resp = paymos_api.handle_webhook()
    assert isinstance(resp, werkzeug_wrappers.Response)
    assert resp.status_code == 200
    assert json.loads(resp.get_data(as_text=True))["status"] == "accepted"
    assert len(received) == 1

    # Real Werkzeug error response carries exact RFC 9457 headers
    bad_builder = werkzeug_test.EnvironBuilder(
        path="/api/method/paymos_payments.api.handle_webhook",
        method="POST",
        data=raw_body,
        content_type="application/json",
        headers={"X-Webhook-Signature": "t=1700000000,v1=" + ("f" * 64)},
    )
    fake.request = werkzeug_wrappers.Request(bad_builder.get_environ())
    err_resp = paymos_api.handle_webhook()
    assert isinstance(err_resp, werkzeug_wrappers.Response)
    assert err_resp.status_code == 401
    assert err_resp.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert err_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert err_resp.headers["Cache-Control"] == "no-store"


def test_r9_a4_03_frappe_settings_and_api_cross_env_webhook_403(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. PaymosSettings.validate() rejects explicit whsec_live_/whsec_test_ conflicts with api_key env
    with pytest.raises(PaymosConfigurationError):
        _FakeSettingsDoc(
            values={"api_key": "pk_live_prod"},
            passwords={"api_secret": "sk_live_prod", "webhook_secret": "whsec_test_wrong"},
        ).validate()

    with pytest.raises(PaymosConfigurationError):
        _FakeSettingsDoc(
            values={"api_key": "pk_live_prod"},
            passwords={
                "api_secret": "sk_live_prod",
                "webhook_secret": "whsec_live_ok",
                "previous_webhook_secret": "whsec_test_wrong",
            },
        ).validate()

    with pytest.raises(PaymosConfigurationError):
        _FakeSettingsDoc(
            values={"api_key": "pk_test_sb"},
            passwords={"api_secret": "sk_test_sb", "webhook_secret": "whsec_live_wrong"},
        ).validate()

    with pytest.raises(PaymosConfigurationError):
        _FakeSettingsDoc(
            values={},
            passwords={
                "webhook_secret": "whsec_live_one",
                "previous_webhook_secret": "whsec_test_two",
            },
        ).validate()

    # Matching prefixes and unprefixed whsec_* continue to pass validate()
    _FakeSettingsDoc(
        values={"api_key": "pk_live_prod"},
        passwords={"api_secret": "sk_live_prod", "webhook_secret": "whsec_live_ok"},
    ).validate()
    _FakeSettingsDoc(
        values={"api_key": "pk_live_prod"},
        passwords={"api_secret": "sk_live_prod", "webhook_secret": "whsec_legacy_unprefixed"},
    ).validate()

    # 2. handle_webhook() blocks Sandbox event on Production api_key BEFORE dedup/hooks (403)
    ts = int(time.time())
    live_secret = "whsec_live_frappe_api"
    sb_raw = json.dumps(
        {
            "event_id": "evt_sb_blocked_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_sb_1", "project_id": "prj_frappe_1", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    sb_sig = build_webhook_signature_header(live_secret, ts, sb_raw)

    live_settings = _FakeSettingsDoc(
        values={"enabled": 1, "api_key": "pk_live_prod", "project_id": "prj_frappe_1"},
        passwords={"webhook_secret": live_secret},
    )
    fired: list[dict[str, Any]] = []
    fake = _FakeFrappe(
        settings=live_settings,
        request=_FakeRequest(
            method="POST",
            headers=_FakeHeaders(
                [("Content-Type", "application/json"), ("X-Webhook-Signature", sb_sig)]
            ),
            raw_body=sb_raw,
        ),
        hooks={"paymos_webhook_received": ["erp.on_wh"]},
        hook_callables={"erp.on_wh": fired.append},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake)
    resp_cross = paymos_api.handle_webhook()
    assert resp_cross.status_code == 403
    assert resp_cross.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp_cross.get_json()["code"] == "environment_mismatch"
    assert fake.db.rows == {}
    assert fired == []

    # 3. Legacy DB row with conflicting api_key=pk_live_ + webhook_secret=whsec_test_ -> 403
    live_raw = json.dumps(
        {
            "event_id": "evt_live_conflict_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_live_1", "project_id": "prj_frappe_1", "is_test": False},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    conflict_secret = "whsec_test_legacy_conflict"
    conflict_sig = build_webhook_signature_header(conflict_secret, ts, live_raw)
    conflict_settings = _FakeSettingsDoc(
        values={"enabled": 1, "api_key": "pk_live_prod", "project_id": "prj_frappe_1"},
        passwords={"webhook_secret": conflict_secret},
    )
    fake_conflict = _FakeFrappe(
        settings=conflict_settings,
        request=_FakeRequest(
            method="POST",
            headers=_FakeHeaders(
                [("Content-Type", "application/json"), ("X-Webhook-Signature", conflict_sig)]
            ),
            raw_body=live_raw,
        ),
        hooks={"paymos_webhook_received": ["erp.on_wh"]},
        hook_callables={"erp.on_wh": fired.append},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake_conflict)
    resp_conflict = paymos_api.handle_webhook()
    assert resp_conflict.status_code == 403
    assert resp_conflict.get_json()["code"] == "environment_mismatch"
    assert fake_conflict.db.rows == {}
    assert fired == []

    # 4. Matching Live event with pk_live_ + whsec_live_ + is_test=False succeeds -> 200
    live_sig = build_webhook_signature_header(live_secret, ts, live_raw)
    fake_ok = _FakeFrappe(
        settings=live_settings,
        request=_FakeRequest(
            method="POST",
            headers=_FakeHeaders(
                [("Content-Type", "application/json"), ("X-Webhook-Signature", live_sig)]
            ),
            raw_body=live_raw,
        ),
        hooks={"paymos_webhook_received": ["erp.on_wh"]},
        hook_callables={"erp.on_wh": fired.append},
    )
    monkeypatch.setattr(paymos_api, "frappe", fake_ok)
    resp_ok = paymos_api.handle_webhook()
    assert resp_ok.status_code == 200
    assert resp_ok.get_json()["status"] == "accepted"
    assert len(fired) == 1
