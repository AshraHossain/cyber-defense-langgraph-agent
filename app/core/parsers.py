"""Pure deterministic multi-format security log parsers with secret/PII redaction."""

from __future__ import annotations

import json
import re
from typing import Any

from app.models.schemas import SecurityEvent

MAX_EVENTS_PER_REQUEST: int = 500

_INJECTION_TAG_RE = re.compile(r"</?\s*untrusted_context\s*>", flags=re.IGNORECASE)
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", flags=re.IGNORECASE),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b"),
        "[REDACTED_JWT]",
    ),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
)

_SSH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+sshd\[\d+\]:\s+"
    r"(?P<outcome>Failed|Accepted)\s+(?:password|publickey)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>[^\s]+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)
_WAF_RE = re.compile(
    r"^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]+?)\s+HTTP/[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)
_DNS_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?:DNS|FW|FIREWALL)\s+.*?src=(?P<src>[A-Za-z0-9._:-]+)\s+"
    r"dst=(?P<dst>[A-Za-z0-9._:-]+)\s+(?:query=(?P<query>\S+))?"
    r"(?:.*?bytes_out=(?P<bytes>\d+))?",
    flags=re.IGNORECASE,
)


class EventLimitExceededError(ValueError):
    """Raised when a log submission exceeds MAX_EVENTS_PER_REQUEST (fail-closed)."""


def sanitize_log_text(text: str) -> str:
    """Neutralize prompt-injection XML boundary tags and strip control characters."""
    cleaned = _INJECTION_TAG_RE.sub("[REDACTED_TAG]", text)
    return "".join(ch for ch in cleaned if ch == "\n" or ch == "\t" or ord(ch) >= 32).strip()


def redact_secrets_and_pii(text: str) -> tuple[str, int]:
    """Deterministically scrub AWS keys, Bearer tokens, JWTs, emails, and SSNs."""
    redacted = text
    total = 0
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted, n = pattern.subn(replacement, redacted)
        total += n
    return redacted, total


def _scrub_value(val: Any) -> tuple[Any, int]:
    """Recursively sanitize and redact strings inside decoded JSON structures."""
    if isinstance(val, str):
        return redact_secrets_and_pii(sanitize_log_text(val))
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        total = 0
        for k, v in val.items():
            sk, nk = redact_secrets_and_pii(sanitize_log_text(str(k)))
            sv, nv = _scrub_value(v)
            out[sk] = sv
            total += nk + nv
        return out, total
    if isinstance(val, list):
        out_list: list[Any] = []
        total = 0
        for item in val:
            si, ni = _scrub_value(item)
            out_list.append(si)
            total += ni
        return out_list, total
    return val, 0


def _parse_cloudtrail_obj(
    obj: dict[str, Any],
    event_id: str,
) -> tuple[SecurityEvent | None, int]:
    if "eventName" not in obj:
        return None, 0
    scrubbed_obj, redactions = _scrub_value(obj)
    identity = (
        scrubbed_obj.get("userIdentity")
        if isinstance(scrubbed_obj.get("userIdentity"), dict)
        else {}
    )
    principal = str(
        identity.get("userName") or identity.get("arn") or identity.get("principalId") or "unknown"
    )
    meta: dict[str, Any] = {}
    req_params = scrubbed_obj.get("requestParameters")
    if isinstance(req_params, dict):
        meta["requestParameters"] = req_params
    if scrubbed_obj.get("userAgent"):
        meta["user_agent"] = str(scrubbed_obj["userAgent"])[:256]
    safe_excerpt = json.dumps(scrubbed_obj, ensure_ascii=True)[:1000]
    return (
        SecurityEvent(
            event_id=event_id,
            timestamp=str(scrubbed_obj.get("eventTime", ""))[:64],
            source_type="cloudtrail",
            src_ip=str(scrubbed_obj.get("sourceIPAddress", ""))[:64],
            dst_host=str(scrubbed_obj.get("eventSource", "iam.amazonaws.com"))[:128],
            principal=principal[:128],
            action=str(scrubbed_obj.get("eventName", ""))[:128],
            status=str(scrubbed_obj.get("errorCode") or "success")[:64],
            raw_excerpt=safe_excerpt,
            metadata=meta,
        ),
        redactions,
    )


def _parse_single_line(
    line: str,
    event_id: str,
    log_type: str,
) -> tuple[SecurityEvent | None, int]:
    sanitized = sanitize_log_text(line)
    redacted, redactions = redact_secrets_and_pii(sanitized)

    if log_type in {"auto", "cloudtrail"} and sanitized.startswith("{"):
        try:
            obj = json.loads(sanitized)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            ev, ct_redactions = _parse_cloudtrail_obj(obj, event_id)
            if ev is not None:
                return ev, max(redactions, ct_redactions)

    if log_type in {"auto", "ssh"}:
        m_ssh = _SSH_RE.match(redacted)
        if m_ssh:
            outcome = "failed" if m_ssh.group("outcome").lower() == "failed" else "success"
            return (
                SecurityEvent(
                    event_id=event_id,
                    timestamp=m_ssh.group("ts"),
                    source_type="ssh",
                    src_ip=m_ssh.group("ip"),
                    dst_host=m_ssh.group("host"),
                    principal=m_ssh.group("user")[:128],
                    action="ssh_login",
                    status=outcome,
                    raw_excerpt=redacted[:1000],
                ),
                redactions,
            )

    if log_type in {"auto", "waf"}:
        m_waf = _WAF_RE.match(redacted)
        if m_waf:
            raw_bytes = m_waf.group("bytes")
            bytes_out = int(raw_bytes) if raw_bytes.isdigit() else 0
            return (
                SecurityEvent(
                    event_id=event_id,
                    timestamp=m_waf.group("ts"),
                    source_type="waf",
                    src_ip=m_waf.group("ip"),
                    dst_host="waf-edge",
                    principal=m_waf.group("user")[:128],
                    action=f"{m_waf.group('method')} {m_waf.group('path')}"[:128],
                    status=m_waf.group("status"),
                    raw_excerpt=redacted[:1000],
                    bytes_out=bytes_out,
                    metadata={"user_agent": m_waf.group("ua")[:256]},
                ),
                redactions,
            )

    if log_type in {"auto", "dns"}:
        m_dns = _DNS_RE.match(redacted)
        if m_dns:
            query = m_dns.group("query") or "flow"
            raw_bytes = m_dns.group("bytes")
            bytes_out = int(raw_bytes) if raw_bytes and raw_bytes.isdigit() else 0
            return (
                SecurityEvent(
                    event_id=event_id,
                    timestamp=m_dns.group("ts"),
                    source_type="dns",
                    src_ip=m_dns.group("src"),
                    dst_host=m_dns.group("dst"),
                    principal="",
                    action=query[:128],
                    status="observed",
                    raw_excerpt=redacted[:1000],
                    bytes_out=bytes_out,
                    metadata={"query": query[:256]},
                ),
                redactions,
            )

    return None, 0


def parse_logs(
    raw_text: str,
    log_type: str = "auto",
) -> tuple[list[SecurityEvent], int, int]:
    """Parse raw logs into normalized, secret-redacted SecurityEvent objects.

    Returns `(events, unparsed_lines, redactions_applied)`.
    Fails closed with `EventLimitExceededError` if input exceeds `MAX_EVENTS_PER_REQUEST`.
    """
    stripped = raw_text.strip()
    if not stripped:
        return [], 0, 0

    # Support top-level JSON arrays of CloudTrail events (e.g. {"Records": [...]} or [...])
    raw_lines: list[str] = []
    if stripped.startswith("[") or (stripped.startswith("{") and '"Records"' in stripped):
        try:
            parsed_json = json.loads(stripped)
            if isinstance(parsed_json, dict) and isinstance(parsed_json.get("Records"), list):
                parsed_json = parsed_json["Records"]
            if isinstance(parsed_json, list):
                if len(parsed_json) > MAX_EVENTS_PER_REQUEST:
                    raise EventLimitExceededError(
                        f"Log payload has {len(parsed_json)} events, "
                        f"exceeding limit of {MAX_EVENTS_PER_REQUEST}"
                    )
                raw_lines = [json.dumps(item) for item in parsed_json]
        except json.JSONDecodeError:
            raw_lines = []

    if not raw_lines:
        raw_lines = [ln for ln in stripped.splitlines() if ln.strip()]
        if len(raw_lines) > MAX_EVENTS_PER_REQUEST:
            raise EventLimitExceededError(
                f"Log payload has {len(raw_lines)} lines, "
                f"exceeding limit of {MAX_EVENTS_PER_REQUEST}"
            )

    events: list[SecurityEvent] = []
    unparsed = 0
    total_redactions = 0
    for line in raw_lines:
        next_id = f"EVT-{len(events) + 1:03d}"
        ev, n_red = _parse_single_line(line, event_id=next_id, log_type=log_type)
        if ev is not None:
            events.append(ev)
            total_redactions += n_red
        else:
            unparsed += 1
    return events, unparsed, total_redactions
