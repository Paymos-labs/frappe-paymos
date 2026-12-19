# SPDX-License-Identifier: MIT
"""Linear-time O(N) secret redaction, header sanitization, and control-char scrubbing.

Protects logs, exceptions, and RFC 9457 ProblemDetails responses from leaking
Paymos API keys (``pk_*``, ``rk_*``), signing secrets (``sk_*``), webhook
secrets (``whsec_*``), ``Authorization: HMAC-SHA256 ...`` tokens, or ``v1=<hex>``
webhook signatures — including JSON-escaped and percent-encoded forms.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import NoReturn, Optional
from urllib.parse import quote

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LEN = 6
_MAX_DECODE_PASSES = 6

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_LINE_AND_TAB_RE = re.compile(r"[\r\n\t\u2028\u2029]")
_REMAINING_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_AUTH_HMAC_RE = re.compile(
    r"(HMAC-SHA256[ \t]+)"
    r"((?:\[REDACTED\]|[^\s:,\"'}\]);\\]+)"
    r":(?:\[REDACTED\]|(?:\\/|[^\s:,\"'}\]);\\])+))",
    re.IGNORECASE | re.ASCII,
)
_CREDENTIAL_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])((?:(?:pk|rk|sk)_(?:live|test)_|whsec_))((?:\\/|[!#$%*+\-./0-9=@A-Z^_a-z|~])+)",
    re.IGNORECASE | re.ASCII,
)
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature|x-.*(?:secret|token|key))$",
    re.IGNORECASE | re.ASCII,
)
_TRAILING_PUNCT = frozenset(".!?:")


@dataclass(frozen=True)
class _MappedDecodeState:
    text: str
    starts: list[int]
    ends: list[int]


def _is_ascii_alnum(code: int) -> bool:
    return (
        (0x30 <= code <= 0x39)
        or (0x41 <= code <= 0x5A)
        or (0x61 <= code <= 0x7A)
    )


def _is_hex_digit(code: int) -> bool:
    return (
        (0x30 <= code <= 0x39)
        or (0x41 <= code <= 0x46)
        or (0x61 <= code <= 0x66)
    )


def _is_printable_ascii(cp: int) -> bool:
    return 0x20 <= cp <= 0x7E


def _parse_hex_slice(text: str, start: int, length: int) -> int:
    end = start + length
    if start < 0 or end > len(text):
        return -1
    for idx in range(start, end):
        if not _is_hex_digit(ord(text[idx])):
            return -1
    return int(text[start:end], 16)


def _ascii_lower(text: str) -> str:
    """Length-preserving ASCII-only lowercasing (safe for Unicode characters like U+0130)."""
    out: list[str] = []
    last = 0
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0x41 <= code <= 0x5A:
            if idx > last:
                out.append(text[last:idx])
            out.append(chr(code + 0x20))
            last = idx + 1
    if last == 0:
        return text
    if last < len(text):
        out.append(text[last:])
    return "".join(out)


def _split_trailing_punct(token: str) -> tuple[str, str]:
    end = len(token)
    while end > 0 and token[end - 1] in _TRAILING_PUNCT:
        end -= 1
    return token[:end], token[end:]


def _decode_one_pass(state: _MappedDecodeState) -> tuple[_MappedDecodeState, bool]:
    text = state.text
    starts = state.starts
    ends = state.ends
    length = len(text)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    changed = False
    i = 0

    while i < length:
        ch = ord(text[i])
        if ch == 0x5C:
            j = i
            while j < length and ord(text[j]) == 0x5C:
                j += 1
            if j < length:
                next_ch = ord(text[j])
                run_len = j - i
                decoded_char: Optional[str] = None
                escape_end_idx = -1

                if next_ch == 0x2F:
                    decoded_char = "/"
                    escape_end_idx = j
                elif next_ch == 0x78 and j + 2 < length:
                    cp = _parse_hex_slice(text, j + 1, 2)
                    if cp >= 0 and _is_printable_ascii(cp):
                        decoded_char = chr(cp)
                        escape_end_idx = j + 2
                elif next_ch == 0x75 and j + 4 < length:
                    cp = _parse_hex_slice(text, j + 1, 4)
                    if cp >= 0 and _is_printable_ascii(cp):
                        decoded_char = chr(cp)
                        escape_end_idx = j + 4

                if decoded_char is not None:
                    if run_len >= 3 and (run_len % 2) == 1:
                        out_chars.append("\\")
                        out_starts.append(starts[i])
                        out_ends.append(ends[j - 2])
                        out_chars.append(decoded_char)
                        out_starts.append(starts[j - 1])
                        out_ends.append(ends[escape_end_idx])
                    else:
                        out_chars.append(decoded_char)
                        out_starts.append(starts[i])
                        out_ends.append(ends[escape_end_idx])
                    changed = True
                    i = escape_end_idx + 1
                    continue

            out_chars.extend("\\" * (j - i))
            out_starts.extend(starts[i:j])
            out_ends.extend(ends[i:j])
            i = j
            continue

        if ch == 0x25 and i + 2 < length:
            cp = _parse_hex_slice(text, i + 1, 2)
            if cp >= 0 and _is_printable_ascii(cp):
                out_chars.append(chr(cp))
                out_starts.append(starts[i])
                out_ends.append(ends[i + 2])
                changed = True
                i += 3
                continue

        out_chars.append(text[i])
        out_starts.append(starts[i])
        out_ends.append(ends[i])
        i += 1

    return _MappedDecodeState("".join(out_chars), out_starts, out_ends), changed


def _build_decoded_states(text: str) -> list[_MappedDecodeState]:
    length = len(text)
    initial = _MappedDecodeState(text, list(range(length)), list(range(1, length + 1)))
    states = [initial]
    if "\\" not in text and "%" not in text:
        return states
    current = initial
    for _ in range(_MAX_DECODE_PASSES):
        next_state, changed = _decode_one_pass(current)
        if not changed:
            break
        current = next_state
        states.append(current)
    return states


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    """Collect explicit secrets (>=6 chars, skipping substrings of [REDACTED])."""
    redacted_upper = REDACTED.upper()
    candidates: set[str] = set()

    def _add(val: str) -> None:
        if len(val) < MIN_EXPLICIT_SECRET_LEN:
            return
        if val.upper() in redacted_upper:
            return
        candidates.add(val)

    for raw in secrets:
        if not isinstance(raw, str):
            continue
        _add(raw)
        if len(raw) < MIN_EXPLICIT_SECRET_LEN or raw.upper() in redacted_upper:
            continue
        try:
            url_enc = quote(raw, safe="")
            if url_enc != raw:
                _add(url_enc)
        except UnicodeEncodeError:
            pass
        try:
            json_enc = json.dumps(raw, ensure_ascii=True)[1:-1]
            if json_enc != raw:
                _add(json_enc)
        except (TypeError, ValueError):
            pass
        if "/" in raw:
            _add(raw.replace("/", "\\/"))

    return sorted(candidates, key=len, reverse=True)


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if s >= 0 and e > s]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _redact_encoded_explicit_secrets(text: str, explicit_secrets: list[str]) -> str:
    if not explicit_secrets or ("\\" not in text and "%" not in text):
        return text
    states = _build_decoded_states(text)
    if len(states) <= 1:
        return text
    spans: list[tuple[int, int]] = []
    for state in states[1:]:
        hay = state.text
        hay_len = len(hay)
        for secret in explicit_secrets:
            sec_len = len(secret)
            if sec_len > hay_len:
                continue
            pos = 0
            while pos <= hay_len - sec_len:
                idx = hay.find(secret, pos)
                if idx == -1:
                    break
                end_idx = idx + sec_len - 1
                spans.append((state.starts[idx], state.ends[end_idx]))
                pos = idx + sec_len
    if not spans:
        return text
    merged = _merge_spans(spans)
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _redact_v1_hex(text: str) -> str:
    """Strictly O(N) single-pass redaction of ``v1=<hex>`` webhook signatures."""
    if "v1=" not in text and "V1=" not in text:
        return text
    lower = _ascii_lower(text)
    length = len(text)
    parts: list[str] = []
    cursor = 0
    pos = 0

    while pos < length:
        idx = lower.find("v1=", pos)
        if idx == -1:
            break
        left_ok = idx == 0 or not _is_ascii_alnum(ord(text[idx - 1]))
        if not left_ok:
            pos = idx + 3
            continue

        hex_start = idx + 3
        hex_end = hex_start
        while hex_end < length and _is_hex_digit(ord(text[hex_end])):
            hex_end += 1

        hex_len = hex_end - hex_start
        right_ok = hex_end == length or not _is_ascii_alnum(ord(text[hex_end]))
        if hex_len >= 16 and right_ok:
            parts.append(text[cursor:hex_start])
            parts.append(REDACTED)
            cursor = hex_end
            pos = hex_end
        else:
            pos = hex_end if hex_end > hex_start else idx + 3

    if cursor == 0:
        return text
    if cursor < length:
        parts.append(text[cursor:])
    return "".join(parts)


def scrub_control_chars(text: str) -> str:
    """Strip ANSI escapes and ASCII/C1/Unicode control/line-separator characters."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = _ANSI_CSI_RE.sub("", text)
    cleaned = _ANSI_OSC_RE.sub("", cleaned)
    cleaned = _LINE_AND_TAB_RE.sub(" ", cleaned)
    cleaned = _REMAINING_CONTROL_RE.sub("", cleaned)
    return cleaned


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact explicit secrets and Paymos credential tokens in linear O(N) time."""
    if not isinstance(text, str) or not text:
        return ""

    result = text

    if secrets:
        expanded = _expand_explicit_secrets(secrets)
        for secret in expanded:
            if secret in result:
                result = result.replace(secret, REDACTED)
        result = _redact_encoded_explicit_secrets(result, expanded)

    def _replace_auth(match: re.Match[str]) -> str:
        prefix = match.group(1)
        token = match.group(2)
        core, trailing = _split_trailing_punct(token)
        if not core:
            return match.group(0)
        return f"{prefix}{REDACTED}{trailing}"

    result = _AUTH_HMAC_RE.sub(_replace_auth, result)

    def _replace_prefix(match: re.Match[str]) -> str:
        body = match.group(2)
        core, trailing = _split_trailing_punct(body)
        if not core:
            return match.group(0)
        if all(ch == "*" for ch in core):
            return match.group(0)
        return f"{REDACTED}{trailing}"

    result = _CREDENTIAL_PREFIX_RE.sub(_replace_prefix, result)
    result = _redact_v1_hex(result)
    return result


def mask_api_key(api_key: Optional[str]) -> str:
    """Return a non-sensitive masked API key label such as ``pk_test_****``."""
    if not isinstance(api_key, str) or not api_key:
        return ""
    for prefix in ("pk_live_", "pk_test_", "rk_live_", "rk_test_"):
        if api_key.startswith(prefix):
            return f"{prefix}****"
    return "****"


def sanitize_headers(
    headers: Optional[Mapping[str, str]],
    secrets: Sequence[str] = (),
) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive headers and secret values redacted."""
    safe: dict[str, str] = {}
    if not headers:
        return safe
    for key, value in headers.items():
        lower_key = _ascii_lower(str(key))
        if _SENSITIVE_HEADER_RE.match(lower_key):
            safe[lower_key] = REDACTED
        else:
            safe[scrub_control_chars(redact_secrets(lower_key, secrets))] = (
                scrub_control_chars(redact_secrets(str(value), secrets))
            )
    return safe


def reject_json_constant(token: str) -> NoReturn:
    """Reject non-standard JSON constants (``NaN``, ``Infinity``, ``-Infinity``)."""
    raise ValueError(f"Non-standard JSON constant is not allowed: {token}")
