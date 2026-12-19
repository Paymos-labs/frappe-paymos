# SPDX-License-Identifier: MIT
"""Controller and atomic DB deduplication store for ``Paymos Webhook Event``.

Uses ``autoname = "field:event_id"`` with a unique primary key so concurrent
Frappe workers race atomically at the database constraint layer inside a DB
savepoint (safe on both MariaDB and PostgreSQL). If downstream
``paymos_webhook_received`` hooks raise an exception, ``release()`` rolls back
uncommitted DB changes and permanently deletes the claimed record so Paymos
can retry cleanly without creating ``Deleted Document`` bloat.
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from typing import Any, Optional

try:
    import frappe  # type: ignore[import-not-found]
    from frappe.model.document import Document as _BaseDocument  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised in standalone mode
    frappe = None

    class _BaseDocument:  # type: ignore[no-redef]
        """Lightweight standalone stand-in when Frappe is not installed."""

        def __init__(self, values: Optional[dict[str, Any]] = None) -> None:
            if values:
                for key, val in values.items():
                    setattr(self, key, val)


DOCTYPE_NAME = "Paymos Webhook Event"
VALID_STATUSES = ("Processing", "Processed")


def _extract_resource_id(event: Mapping[str, Any]) -> str:
    data = event.get("data")
    if isinstance(data, Mapping):
        for key in ("invoice_id", "withdrawal_id", "payment_channel_id", "id"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:140]
    return ""


def _extract_project_id(event: Mapping[str, Any]) -> str:
    data = event.get("data")
    if isinstance(data, Mapping):
        val = data.get("project_id")
        if isinstance(val, str) and val.strip():
            return val.strip()[:140]
    top = event.get("project_id")
    if isinstance(top, str) and top.strip():
        return top.strip()[:140]
    return ""


def _has_duplicate_db_code(exc: BaseException) -> bool:
    """Detect explicit MariaDB/MySQL (1062) or PostgreSQL (23505) unique-key codes only."""
    seen: set[int] = set()
    candidates: list[Any] = [exc]
    while candidates:
        current = candidates.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))

        pgcode = getattr(current, "pgcode", None)
        if pgcode == "23505":
            return True

        errno = getattr(current, "errno", None)
        if isinstance(errno, int) and not isinstance(errno, bool) and errno == 1062:
            return True

        args = getattr(current, "args", None)
        if isinstance(args, tuple) and args:
            first = args[0]
            if isinstance(first, int) and not isinstance(first, bool) and first == 1062:
                return True

        for attr in ("orig", "__cause__", "__context__"):
            nested = getattr(current, attr, None)
            if nested is not None and id(nested) not in seen:
                candidates.append(nested)
    return False


def _is_duplicate_error(frappe_mod: Any, exc: BaseException) -> bool:
    """Strictly detect unique/primary-key collisions (never broad IntegrityError)."""
    dup_types: list[type[BaseException]] = []
    for attr in ("DuplicateEntryError", "UniqueValidationError"):
        candidate = getattr(frappe_mod, attr, None)
        if isinstance(candidate, type) and issubclass(candidate, BaseException):
            dup_types.append(candidate)
    if dup_types and isinstance(exc, tuple(dup_types)):
        return True

    db = getattr(frappe_mod, "db", None)
    if db is not None:
        for checker_name in (
            "is_duplicate_entry",
            "is_primary_key_violation",
            "is_unique_key_violation",
        ):
            checker = getattr(db, checker_name, None)
            if callable(checker):
                try:
                    if bool(checker(exc)):
                        return True
                except Exception:
                    pass

    return _has_duplicate_db_code(exc)


def _rollback_savepoint(db: Any, savepoint_name: Optional[str]) -> None:
    if db is None:
        return
    rollback = getattr(db, "rollback", None)
    if not callable(rollback):
        return
    if savepoint_name:
        try:
            rollback(save_point=savepoint_name)
            return
        except TypeError:
            pass
    rollback()


def _trim_message_log(frappe_mod: Any, prev_len: Optional[int]) -> None:
    if prev_len is None:
        return
    local = getattr(frappe_mod, "local", None)
    msg_log = getattr(local, "message_log", None)
    if isinstance(msg_log, list) and len(msg_log) > prev_len:
        del msg_log[prev_len:]


class PaymosWebhookEvent(_BaseDocument):
    """Frappe DocType controller for idempotent Paymos webhook event records."""

    def validate(self) -> None:
        event_id = getattr(self, "event_id", None)
        event_type = getattr(self, "event_type", None)
        status = getattr(self, "status", "Processing")
        if not isinstance(event_id, str) or not event_id.strip():
            if frappe is not None and callable(getattr(frappe, "throw", None)):
                frappe.throw("event_id is required.")
            raise ValueError("event_id is required.")
        if not isinstance(event_type, str) or not event_type.strip():
            if frappe is not None and callable(getattr(frappe, "throw", None)):
                frappe.throw("event_type is required.")
            raise ValueError("event_type is required.")
        if status not in VALID_STATUSES:
            if frappe is not None and callable(getattr(frappe, "throw", None)):
                frappe.throw("status must be 'Processing' or 'Processed'.")
            raise ValueError("status must be 'Processing' or 'Processed'.")


class FrappeWebhookEventStore:
    """Atomic ``Paymos Webhook Event`` DB store implementing ``EventDeduplicationStore``."""

    def __init__(self, frappe_module: Any) -> None:
        self._frappe = frappe_module

    def claim(self, event_id: str, event: Mapping[str, Any], *, timestamp: int) -> bool:
        """Atomically insert a unique ``Paymos Webhook Event`` row inside a DB savepoint."""
        data = event.get("data")
        is_test = bool(data.get("is_test")) if isinstance(data, Mapping) else False
        doc_payload: dict[str, Any] = {
            "doctype": DOCTYPE_NAME,
            "event_id": event_id,
            "event_type": str(event.get("event_type", ""))[:140],
            "status": "Processing",
            "project_id": _extract_project_id(event),
            "resource_id": _extract_resource_id(event),
            "is_test": 1 if is_test else 0,
            "occurred_at": int(event.get("occurred_at") or timestamp),
            "signature_timestamp": int(event.get("_signature_timestamp") or timestamp),
            "payload_sha256": str(event.get("_payload_sha256") or "")[:64],
        }
        db = getattr(self._frappe, "db", None)
        sp_name: Optional[str] = None
        savepoint_fn = getattr(db, "savepoint", None) if db is not None else None
        if callable(savepoint_fn):
            sp_name = f"paymos_wh_{secrets.token_hex(6)}"
            savepoint_fn(sp_name)

        local = getattr(self._frappe, "local", None)
        msg_log = getattr(local, "message_log", None)
        prev_msg_len = len(msg_log) if isinstance(msg_log, list) else None

        try:
            doc = self._frappe.get_doc(doc_payload)
            doc.insert(ignore_permissions=True)
            if sp_name and db is not None:
                release_sp = getattr(db, "release_savepoint", None)
                if callable(release_sp):
                    release_sp(sp_name)
            if db is not None and callable(getattr(db, "commit", None)):
                db.commit()
            return True
        except Exception as exc:
            if _is_duplicate_error(self._frappe, exc):
                _rollback_savepoint(db, sp_name)
                _trim_message_log(self._frappe, prev_msg_len)
                return False
            _rollback_savepoint(db, sp_name)
            raise

    def mark_processed(self, event_id: str) -> None:
        """Mark the claimed ``Paymos Webhook Event`` as ``Processed`` and commit."""
        db = getattr(self._frappe, "db", None)
        if db is not None and callable(getattr(db, "set_value", None)):
            db.set_value(DOCTYPE_NAME, event_id, "status", "Processed")
        if db is not None and callable(getattr(db, "commit", None)):
            db.commit()

    def release(self, event_id: str) -> None:
        """Roll back failed hook transaction and permanently delete the claimed lock row."""
        db = getattr(self._frappe, "db", None)
        if db is not None and callable(getattr(db, "rollback", None)):
            db.rollback()
        delete_doc = getattr(self._frappe, "delete_doc", None)
        if callable(delete_doc):
            try:
                delete_doc(
                    DOCTYPE_NAME,
                    event_id,
                    ignore_permissions=True,
                    ignore_missing=True,
                    force=True,
                    delete_permanently=True,
                )
            except TypeError:
                delete_doc(
                    DOCTYPE_NAME,
                    event_id,
                    ignore_permissions=True,
                    ignore_missing=True,
                )
        elif db is not None and callable(getattr(db, "delete", None)):
            db.delete(DOCTYPE_NAME, {"name": event_id})
        if db is not None and callable(getattr(db, "commit", None)):
            db.commit()
