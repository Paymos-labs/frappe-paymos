# SPDX-License-Identifier: MIT
"""Unit and security tests for ``paymos_payments.paymos.client``."""

from __future__ import annotations

import email.message
import io
import json
import ssl
import urllib.error
import urllib.request
from typing import Any

import pytest

from paymos_payments.paymos.client import (
    PaymosClient,
    build_ssl_context,
    validate_api_key,
    validate_api_secret,
    validate_canonical_base_url,
)
from paymos_payments.paymos.problem import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTransportError,
)


class _StubResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self.code = status
        self.msg = "OK"
        self._buf = io.BytesIO(body)
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def info(self) -> email.message.Message:
        return self.headers

    def getcode(self) -> int:
        return self.status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def read1(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def close(self) -> None:
        self._buf.close()

    def __enter__(self) -> _StubResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


class _RecordingHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, outcomes: list[Any]) -> None:
        super().__init__()
        self._outcomes = list(outcomes)
        self.requests: list[dict[str, Any]] = []

    def https_open(self, req: urllib.request.Request) -> Any:
        self.requests.append(
            {
                "method": req.get_method(),
                "url": req.full_url,
                "headers": {k.lower(): v for k, v in req.header_items()},
                "body": req.data,
            }
        )
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _http_error(
    url: str,
    status: int,
    body: bytes = b"{}",
    headers: dict[str, str] | None = None,
) -> urllib.error.HTTPError:
    msg = email.message.Message()
    for k, v in (headers or {}).items():
        msg[k] = v
    return urllib.error.HTTPError(url, status, "err", msg, io.BytesIO(body))


def test_base_url_and_credential_validation() -> None:
    assert validate_canonical_base_url("https://api.paymos.io") == "https://api.paymos.io"
    assert validate_canonical_base_url("https://api.paymos.io/") == "https://api.paymos.io"

    for bad_url in (
        "",
        "http://api.paymos.io",
        "https://api.paymos.io:443",
        "https://api.paymos.io.",
        "https://other.paymos.io",
        "https://evil.example",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?x=1",
    ):
        with pytest.raises(PaymosConfigurationError):
            validate_canonical_base_url(bad_url)

    assert validate_api_key("pk_test_123") == ("pk_test_123", "payment", "test")
    assert validate_api_key("rk_live_456") == ("rk_live_456", "payout", "live")
    assert validate_api_secret("sk_test_abc", "test") == "sk_test_abc"

    # Reject environment mismatch (test key + live secret)
    with pytest.raises(PaymosConfigurationError, match="environment"):
        PaymosClient(api_key="pk_test_123", api_secret="sk_live_abc")

    # Verify TLS 1.2+ context
    ctx = build_ssl_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_get_time_and_get_balances_live_wire_contracts() -> None:
    handler = _RecordingHTTPSHandler(
        [
            _StubResponse(200, b'{"server_time":1700000123}'),
            _StubResponse(
                200,
                b'[{"currency":"USDT","available":"125.50"},{"currency":"XAUT","available":"0.125000"}]',
            ),
        ]
    )
    unauth = PaymosClient(https_handler=handler)
    time_res = unauth.get_time()
    assert time_res == {"server_time": 1700000123}
    assert handler.requests[0]["url"] == "https://api.paymos.io/v1/time"
    assert "authorization" not in handler.requests[0]["headers"]

    payout = PaymosClient(
        api_key="rk_test_payout",
        api_secret="sk_test_payout",
        clock=lambda: 1700000000.0,
        https_handler=handler,
    )
    balances = payout.get_balances()
    assert isinstance(balances, list)
    assert len(balances) == 2
    assert balances[0]["currency"] == "USDT"
    assert balances[1]["currency"] == "XAUT"
    assert handler.requests[1]["url"] == "https://api.paymos.io/v1/balances"
    assert handler.requests[1]["headers"]["authorization"].startswith("HMAC-SHA256 rk_test_payout:")
    assert handler.requests[1]["headers"]["x-request-timestamp"] == "1700000000"

    # Payment key cannot call GET /v1/balances
    payment = PaymosClient(api_key="pk_test_pay", api_secret="sk_test_pay", https_handler=handler)
    with pytest.raises(PaymosConfigurationError, match="payout"):
        payment.get_balances()


def test_invoices_cancel_confirm_payment_and_checkout_url_allowlist() -> None:
    handler = _RecordingHTTPSHandler(
        [
            _StubResponse(
                201,
                json.dumps(
                    {
                        "invoice_id": "inv_frappe_1",
                        "project_id": "prj_erp_1",
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": True,
                        "payment_url": "https://checkout.paymos.io/invoice/inv_frappe_1",
                    }
                ).encode("utf-8"),
            ),
            _StubResponse(200, b'{"invoice_id":"inv_frappe_1","status":"awaiting_payment"}'),
            _StubResponse(200, b'{"invoice_id":"inv_frappe_1","status":"cancelled"}'),
        ]
    )
    client = PaymosClient(
        api_key="pk_test_erp",
        api_secret="sk_test_erp",
        clock=lambda: 1700000000.0,
        https_handler=handler,
    )

    inv = client.create_invoice(
        project_id="prj_erp_1",
        amount="47.00",
        currency="USD",
        external_order_id="ACC-SINV-2026-00001",
        products=[
            {
                "title": "ERP License",
                "description": None,
                "quantity": 1,
                "unit_amount": "47.00",
            }
        ],
    )
    assert inv["invoice_id"] == "inv_frappe_1"
    sent_payload = json.loads(handler.requests[0]["body"].decode("utf-8"))
    # Omit null optional description per contract.json products_wire
    assert "description" not in sent_payload["products"][0]

    confirmed = client.confirm_invoice_payment(
        "inv_frappe_1", currency="USDT", network="TRC20"
    )
    assert confirmed["status"] == "awaiting_payment"
    confirm_body = json.loads(handler.requests[1]["body"].decode("utf-8"))
    assert confirm_body == {"currency": "USDT", "network": "TRC20"}
    assert handler.requests[1]["url"] == "https://api.paymos.io/v1/invoices/inv_frappe_1/confirm-payment"

    cancelled = client.cancel_invoice("inv_frappe_1", reason="Customer cancelled order")
    assert cancelled["status"] == "cancelled"
    cancel_body = json.loads(handler.requests[2]["body"].decode("utf-8"))
    assert cancel_body == {"reason": "Customer cancelled order"}
    assert handler.requests[2]["url"] == "https://api.paymos.io/v1/invoices/inv_frappe_1/cancel"

    # Reject empty or >500-char cancel reason
    with pytest.raises(PaymosConfigurationError, match="1-500"):
        client.cancel_invoice("inv_frappe_1", reason="   ")
    with pytest.raises(PaymosConfigurationError, match="1-500"):
        client.cancel_invoice("inv_frappe_1", reason="x" * 501)

    # Reject untrusted payment_url returned by upstream
    bad_url_handler = _RecordingHTTPSHandler(
        [
            _StubResponse(
                201,
                b'{"invoice_id":"inv_bad","payment_url":"https://checkout.paymos.io:443/invoice/inv_bad"}',
            )
        ]
    )
    bad_client = PaymosClient(
        api_key="pk_test_erp", api_secret="sk_test_erp", https_handler=bad_url_handler
    )
    with pytest.raises(PaymosError, match="allowlisted Hosted Checkout"):
        bad_client.create_invoice(
            project_id="prj_1", amount="10.00", currency="USD", external_order_id="ord-1"
        )


def test_withdrawals_cancel_and_deposit_only_network_enforcement() -> None:
    handler = _RecordingHTTPSHandler(
        [
            _StubResponse(201, b'{"withdrawal_id":"wdr_1","status":"created"}'),
            _StubResponse(200, b'{"withdrawal_id":"wdr_1","status":"cancelled"}'),
        ]
    )
    payout = PaymosClient(
        api_key="rk_test_payout",
        api_secret="sk_test_payout",
        https_handler=handler,
    )
    # Deposit-only networks NEAR and SUI must be rejected on withdrawals
    for dep_only in ("NEAR", "SUI"):
        with pytest.raises(PaymosConfigurationError, match="deposit-only"):
            payout.create_withdrawal(
                currency="USDT",
                network=dep_only,
                amount="25.00",
                destination_address="addr_1",
            )

    wdr = payout.create_withdrawal(
        currency="USDT",
        network="TON",
        amount="25.00",
        destination_address="UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
    )
    assert wdr["withdrawal_id"] == "wdr_1"
    cancelled = payout.cancel_withdrawal("wdr_1", reason="Operator hold")
    assert cancelled["status"] == "cancelled"
    assert json.loads(handler.requests[1]["body"].decode("utf-8")) == {"reason": "Operator hold"}
    assert handler.requests[1]["url"] == "https://api.paymos.io/v1/withdrawals/wdr_1/cancel"


def test_refunds_and_sandbox_routes_and_pagination() -> None:
    handler = _RecordingHTTPSHandler(
        [
            _StubResponse(201, b'{"withdrawal_id":"wdr_ref_1","mode":"full"}'),
            _StubResponse(200, b'{"withdrawal_id":"wdr_ref_1","status":"completed"}'),
            _StubResponse(200, b'{"items":[{"invoice_id":"inv_1"}],"next_cursor":"cur_2"}'),
            _StubResponse(200, b'{"items":[{"invoice_id":"inv_2"}],"next_cursor":"cur_2"}'),
        ]
    )
    client = PaymosClient(
        api_key="pk_test_erp",
        api_secret="sk_test_erp",
        https_handler=handler,
    )
    refund = client.create_refund(
        invoice_id="inv_1", mode="full", external_order_id="ref-ord-1"
    )
    assert refund["withdrawal_id"] == "wdr_ref_1"
    assert json.loads(handler.requests[0]["body"].decode("utf-8")) == {
        "invoice_id": "inv_1",
        "mode": "full",
        "external_order_id": "ref-ord-1",
    }

    sim = client.simulate_refund("wdr_ref_1", status="completed")
    assert sim["status"] == "completed"
    assert handler.requests[1]["url"] == "https://api.paymos.io/v1/sandbox/refunds/wdr_ref_1/simulate"

    # Production key cannot invoke sandbox routes
    live = PaymosClient(api_key="pk_live_prod", api_secret="sk_live_prod", https_handler=handler)
    with pytest.raises(PaymosConfigurationError, match="Sandbox"):
        live.simulate_refund("wdr_ref_1", status="completed")

    # Pagination rejects repeated cursor loop
    pages = client.paginate(lambda cur: client.list_invoices(cursor=cur))
    first = next(pages)
    assert first["next_cursor"] == "cur_2"
    with pytest.raises(PaymosTransportError, match="repeated"):
        next(pages)


def test_redirects_oversized_responses_retries_and_no_raw_transport_leak() -> None:
    # 302 redirect refused fail-closed with zero retries
    redir_handler = _RecordingHTTPSHandler(
        [_http_error("https://api.paymos.io/v1/time", 302, b"", {"Location": "https://evil.example"})]
    )
    client_redir = PaymosClient(https_handler=redir_handler, sleep=lambda _: None)
    with pytest.raises(PaymosRedirectError):
        client_redir.get_time()
    assert len(redir_handler.requests) == 1

    # Oversized Content-Length rejected fail-closed
    big_handler = _RecordingHTTPSHandler(
        [_StubResponse(200, b"{}", {"Content-Length": str(5 * 1024 * 1024)})]
    )
    client_big = PaymosClient(https_handler=big_handler, max_response_bytes=1024)
    with pytest.raises(PaymosResponseTooLargeError):
        client_big.get_time()

    # Conflicting Content-Length rejected
    cl_msg = email.message.Message()
    cl_msg.add_header("Content-Length", "10")
    cl_msg.add_header("Content-Length", "20")
    resp_conflict = _StubResponse(200, b'{"server_time":1700000000}')
    resp_conflict.headers = cl_msg
    conflict_handler = _RecordingHTTPSHandler([resp_conflict])
    with pytest.raises(PaymosTransportError, match="conflicting Content-Length"):
        PaymosClient(https_handler=conflict_handler).get_time()

    # Retry policy: GET retries 503 & 429; POST retries ONLY 429 (NOT 503)
    sleeps: list[float] = []
    retry_handler = _RecordingHTTPSHandler(
        [
            _http_error("https://api.paymos.io/v1/time", 503, b'{"status":503,"detail":"busy"}'),
            _http_error(
                "https://api.paymos.io/v1/time", 429, b'{"status":429,"detail":"slow"}', {"Retry-After": "1"}
            ),
            _StubResponse(200, b'{"server_time":1700000555}'),
        ]
    )
    retry_client = PaymosClient(
        https_handler=retry_handler, sleep=sleeps.append, max_retries=2
    )
    assert retry_client.get_time()["server_time"] == 1700000555
    assert len(retry_handler.requests) == 3
    assert len(sleeps) == 2 and sleeps[1] >= 1.0

    post_503_handler = _RecordingHTTPSHandler(
        [_http_error("https://api.paymos.io/v1/invoices", 503, b'{"status":503,"code":"unavailable"}')]
    )
    post_client = PaymosClient(
        api_key="pk_test_a", api_secret="sk_test_a", https_handler=post_503_handler, sleep=lambda _: None
    )
    with pytest.raises(PaymosApiError) as exc_info:
        post_client.create_invoice(
            project_id="prj_1", amount="10.00", currency="USD", external_order_id="ord-503"
        )
    assert exc_info.value.status == 503
    assert len(post_503_handler.requests) == 1

    # Transport error hides internal exception message details
    secret_url_err = urllib.error.URLError("internal socket host 10.0.0.5 sk_test_raw_leak")
    err_handler = _RecordingHTTPSHandler([secret_url_err])
    err_client = PaymosClient(
        api_key="pk_test_a",
        api_secret="sk_test_raw_leak",
        https_handler=err_handler,
        max_retries=0,
    )
    with pytest.raises(PaymosTransportError) as transport_exc:
        err_client.get_time()
    assert "10.0.0.5" not in str(transport_exc.value)
    assert "sk_test_raw_leak" not in str(transport_exc.value)


def test_h1_fiat_with_network_rejected_and_m5_bounds_enforced() -> None:
    handler = _RecordingHTTPSHandler(
        [
            _StubResponse(
                201,
                b'{"invoice_id":"inv_usdt_1","payment_url":"https://checkout.paymos.io/invoice/inv_usdt_1"}',
            )
        ]
    )
    client = PaymosClient(api_key="pk_test_erp", api_secret="sk_test_erp", https_handler=handler)

    # H-1: fiat currency + network must be rejected
    with pytest.raises(PaymosConfigurationError, match="fiat"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-fiat-net",
            network="TRC20",
        )
    # Crypto asset + deposit network succeeds
    inv = client.create_invoice(
        project_id="prj_1",
        amount="10.00",
        currency="USDT",
        external_order_id="ord-crypto-net",
        network="TRC20",
    )
    assert inv["invoice_id"] == "inv_usdt_1"

    # M-5: unit_amount whitespace, title/description/quantity/external_order_id/client_id bounds
    with pytest.raises(PaymosConfigurationError, match="without whitespace"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-ws",
            products=[{"title": "Item", "quantity": 1, "unit_amount": " 10.00"}],
        )
    with pytest.raises(PaymosConfigurationError, match="200"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-t",
            products=[{"title": "A" * 201, "quantity": 1, "unit_amount": "10.00"}],
        )
    with pytest.raises(PaymosConfigurationError, match="2000"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-d",
            products=[{"title": "Item", "description": "D" * 2001, "quantity": 1, "unit_amount": "10.00"}],
        )
    with pytest.raises(PaymosConfigurationError, match="2147483647"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-q",
            products=[{"title": "Item", "quantity": 2_147_483_648, "unit_amount": "10.00"}],
        )
    with pytest.raises(PaymosConfigurationError, match="128"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="o" * 129,
        )
    with pytest.raises(PaymosConfigurationError, match="200"):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-c",
            client_id="c" * 201,
        )


def test_h2_ssl_errors_never_retried_and_h3_strict_2xx_utf8() -> None:
    # H-2: direct ssl.SSLError fails closed on attempt 1 (call_count == 1, 0 sleeps)
    sleeps: list[float] = []
    ssl_direct = _RecordingHTTPSHandler([ssl.SSLCertVerificationError("bad cert")])
    c1 = PaymosClient(https_handler=ssl_direct, max_retries=2, sleep=sleeps.append)
    with pytest.raises(PaymosTransportError) as e1:
        c1.get_time()
    assert e1.value.error_code == "tls_error"
    assert len(ssl_direct.requests) == 1
    assert sleeps == []

    # H-2: wrapped URLError(ssl.SSLError) also fails closed on attempt 1
    ssl_wrapped = _RecordingHTTPSHandler(
        [urllib.error.URLError(ssl.SSLCertVerificationError("bad cert"))]
    )
    c2 = PaymosClient(https_handler=ssl_wrapped, max_retries=2, sleep=sleeps.append)
    with pytest.raises(PaymosTransportError) as e2:
        c2.get_time()
    assert e2.value.error_code == "tls_error"
    assert len(ssl_wrapped.requests) == 1
    assert sleeps == []

    # H-3: invalid UTF-8 on 2xx raises PaymosTransportError(invalid_utf8)
    bad_utf8_200 = _RecordingHTTPSHandler([_StubResponse(200, b'{"server_time":\xff}')])
    with pytest.raises(PaymosTransportError) as e3:
        PaymosClient(https_handler=bad_utf8_200).get_time()
    assert e3.value.error_code == "invalid_utf8"

    # H-3: invalid UTF-8 on non-2xx uses replacement decoding and raises PaymosApiError
    bad_utf8_400 = _RecordingHTTPSHandler(
        [_http_error("https://api.paymos.io/v1/time", 400, b"bad\xffbody")]
    )
    with pytest.raises(PaymosApiError) as e4:
        PaymosClient(https_handler=bad_utf8_400).get_time()
    assert e4.value.status == 400
    assert "\ufffd" in e4.value.raw_body


def test_m6_simulate_payment_channel_deposit_and_l4_invoice_payment_url_checks() -> None:
    # M-6: POST /v1/sandbox/payment-channels/{id}/simulate-deposit
    handler = _RecordingHTTPSHandler(
        [
            _StubResponse(200, b'{"id":"pcd_1","status":"confirmed"}'),
            _StubResponse(
                200,
                b'{"invoice_id":"inv_1","payment_url":"https://evil.example/invoice/inv_1"}',
            ),
            _StubResponse(
                200,
                b'{"invoice_id":"inv_1","payment_url":"https://evil.example/invoice/inv_1"}',
            ),
        ]
    )
    client = PaymosClient(api_key="pk_test_erp", api_secret="sk_test_erp", https_handler=handler)
    sim = client.simulate_payment_channel_deposit(
        "pc_1",
        payload={"amount": "10.50", "currency": "USDT", "network": "TON", "stage": "confirmed"},
    )
    assert sim["id"] == "pcd_1"
    assert handler.requests[0]["url"] == "https://api.paymos.io/v1/sandbox/payment-channels/pc_1/simulate-deposit"
    assert json.loads(handler.requests[0]["body"].decode("utf-8")) == {
        "amount": "10.50",
        "currency": "USDT",
        "network": "TON",
        "stage": "confirmed",
    }

    with pytest.raises(PaymosConfigurationError, match="stage"):
        client.simulate_payment_channel_deposit(
            "pc_1",
            payload={"amount": "10.50", "currency": "USDT", "network": "TON", "stage": "invalid"},
        )
    live = PaymosClient(api_key="pk_live_prod", api_secret="sk_live_prod", https_handler=handler)
    with pytest.raises(PaymosConfigurationError, match="Sandbox"):
        live.simulate_payment_channel_deposit("pc_1")

    # L-4: confirm_invoice_payment and cancel_invoice also validate payment_url when present
    with pytest.raises(PaymosError, match="allowlisted Hosted Checkout"):
        client.confirm_invoice_payment("inv_1", currency="USDT", network="TRC20")
    with pytest.raises(PaymosError, match="allowlisted Hosted Checkout"):
        client.cancel_invoice("inv_1", reason="Cancel check")
