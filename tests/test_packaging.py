# SPDX-License-Identifier: MIT
"""Packaging, Frappe v15/v16 app layout, DocType JSON schema, and CI metadata tests."""

from __future__ import annotations

import ast
import json
import pathlib
import re
import sys

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from paymos_payments import __version__, hooks
from paymos_payments.paymos.catalog import DEPOSIT_NETWORKS, SUPPORTED_CURRENCIES

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_pyproject_toml_pep621_flit_core_and_frappe_dependencies() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    build_sys = data["build-system"]
    assert build_sys["build-backend"] == "flit_core.buildapi"
    assert build_sys["requires"] == ["flit_core >=3.4,<4"]

    project = data["project"]
    assert project["name"] == "paymos_payments"
    assert re.fullmatch(r"\d+\.\d+\.\d+", project["version"])
    assert __version__ == project["version"]
    assert project["license"] == {"text": "MIT"}
    assert project["requires-python"] == ">=3.10"
    assert project["dependencies"] == []

    urls = project["urls"]
    assert urls["Homepage"] == "https://paymos.io"
    assert urls["Documentation"] == "https://paymos.io/docs/overview"
    assert urls["Privacy Policy"] == "https://paymos.io/privacy"
    assert urls["Repository"] == "https://github.com/Paymos-labs/frappe-paymos"

    frappe_deps = data["tool"]["bench"]["frappe-dependencies"]
    assert frappe_deps["frappe"] == ">=15.0.0,<17.0.0"


def test_frappe_hooks_and_modules_txt() -> None:
    assert hooks.app_name == "paymos_payments"
    assert hooks.app_version == __version__
    assert hooks.app_title == "Paymos Crypto Payments"
    assert hooks.app_publisher == "Paymos Labs"
    assert hooks.app_email == "support@paymos.io"
    assert hooks.app_license == "MIT"
    assert hooks.app_home == "https://paymos.io/docs/overview"
    assert hooks.paymos_webhook_endpoint == "/api/method/paymos_payments.api.handle_webhook"
    assert "paymos_payments.api.handle_webhook" in hooks.whitelisted_webhook_methods
    assert isinstance(hooks.doc_events, dict)
    assert isinstance(hooks.paymos_webhook_received, list)

    # H-6: verify frappe/bench exact regex parses required_apps cleanly from hooks.py
    hooks_text = (ROOT / "paymos_payments" / "hooks.py").read_text(encoding="utf-8")
    match = re.search(r"required_apps\s+=\s+(.*)", hooks_text)
    assert match is not None, "frappe/bench required_apps regex did not match hooks.py"
    assert ast.literal_eval(match.group(1)) == []

    modules = [
        line.strip()
        for line in (ROOT / "paymos_payments" / "modules.txt").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert modules == ["Paymos Payments"]
    assert (ROOT / "paymos_payments" / "patches.txt").is_file()


def test_paymos_settings_doctype_json_schema() -> None:
    schema_path = (
        ROOT
        / "paymos_payments"
        / "paymos_payments"
        / "doctype"
        / "paymos_settings"
        / "paymos_settings.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["doctype"] == "DocType"
    assert schema["name"] == "Paymos Settings"
    assert schema["module"] == "Paymos Payments"
    assert schema["issingle"] == 1
    assert schema["engine"] == "InnoDB"

    fields = schema["fields"]
    field_names = [f["fieldname"] for f in fields]
    assert schema["field_order"] == field_names
    by_name = {f["fieldname"]: f for f in fields}

    # All 4 secrets MUST use encrypted Password fieldtype
    for secret_field in (
        "api_secret",
        "payout_api_secret",
        "webhook_secret",
        "previous_webhook_secret",
    ):
        assert by_name[secret_field]["fieldtype"] == "Password"

    # System Manager ONLY permissions (L-4: Single DocType has no delete permission)
    perms = schema["permissions"]
    assert len(perms) == 1
    assert perms[0]["role"] == "System Manager"
    assert perms[0]["read"] == 1
    assert perms[0]["write"] == 1
    assert "delete" not in perms[0]

    # Currency & network options match exact Paymos canon
    currency_opts = tuple(by_name["default_currency"]["options"].splitlines())
    assert currency_opts == SUPPORTED_CURRENCIES
    network_opts = tuple(opt for opt in by_name["default_network"]["options"].splitlines() if opt)
    assert network_opts == DEPOSIT_NETWORKS


def test_paymos_webhook_event_doctype_json_schema() -> None:
    schema_path = (
        ROOT
        / "paymos_payments"
        / "paymos_payments"
        / "doctype"
        / "paymos_webhook_event"
        / "paymos_webhook_event.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["doctype"] == "DocType"
    assert schema["name"] == "Paymos Webhook Event"
    assert schema["module"] == "Paymos Payments"
    assert schema["autoname"] == "field:event_id"
    assert schema["allow_rename"] == 0
    assert schema["engine"] == "InnoDB"

    fields = schema["fields"]
    field_names = [f["fieldname"] for f in fields]
    assert schema["field_order"] == field_names
    by_name = {f["fieldname"]: f for f in fields}

    assert by_name["event_id"]["unique"] == 1
    assert by_name["event_id"]["reqd"] == 1
    assert by_name["event_id"]["read_only"] == 1
    # M-2: 64-bit Long Int prevents Year-2038 overflow
    assert by_name["occurred_at"]["fieldtype"] == "Long Int"
    assert by_name["signature_timestamp"]["fieldtype"] == "Long Int"

    perms = schema["permissions"]
    assert len(perms) == 1
    assert perms[0]["role"] == "System Manager"
    assert perms[0]["read"] == 1
    assert perms[0]["create"] == 0
    assert perms[0]["write"] == 0


def test_required_repo_files_exist() -> None:
    for rel in (
        "README.md",
        "LICENSE",
        "SECURITY.md",
        "CHANGELOG.md",
        ".gitignore",
        ".github/workflows/ci.yml",
        "tests/fixtures/contract.json",
    ):
        path = ROOT / rel
        assert path.is_file(), f"Missing required file: {rel}"
        assert path.read_text(encoding="utf-8").strip()

    # C-1: mandatory Nginx body cap hardening documented in README.md and SECURITY.md
    for doc_name in ("README.md", "SECURITY.md"):
        doc_text = (ROOT / doc_name).read_text(encoding="utf-8")
        assert "client_max_body_size 1m" in doc_text
        assert "/api/method/paymos_payments.api.handle_webhook" in doc_text
