import json
import re
from datetime import datetime, timezone
from typing import Any


APACHE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+\S+'
)
AUTH_RE = re.compile(
    r'^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]+)\s+'
    r'(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[\d+\])?:\s+'
    r'.*?(?P<event>Failed password|Accepted password|authentication failure)',
    re.IGNORECASE,
)
AUTH_IP_RE = re.compile(r'\bfrom\s+(?P<ip>[0-9a-fA-F:.]+)')
AUTH_USER_RE = re.compile(r'\bfor\s+(?:(?:invalid|illegal)\s+user\s+)?(?P<user>\S+)', re.IGNORECASE)
AUTH_RHOST_RE = re.compile(r'\brhost=(?P<ip>[0-9a-fA-F:.]+)')
AUTH_LOG_USER_RE = re.compile(r'\buser=(?P<user>\S+)')


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if not value:
        return datetime.now(timezone.utc)
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except ValueError:
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%b %d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(year=datetime.now().year, tzinfo=timezone.utc)
                return parsed
            except ValueError:
                continue
    return datetime.now(timezone.utc)


def normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    status = record.get("status", record.get("status_code"))
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    event = str(record.get("event_type") or record.get("event") or "request").strip().lower()
    result = str(record.get("result") or "").lower()
    failed_value = record.get("failed", False)
    failed = failed_value is True or (
        isinstance(failed_value, str) and failed_value.strip().lower() in {"true", "1", "yes"}
    )
    failed = failed or result in {"failure", "failed", "denied"}
    if status in (401, 403) or "fail" in event or "denied" in event:
        failed = True
    if failed and event == "request":
        event = "authentication_failure"
    return {
        "timestamp": _parse_timestamp(record.get("timestamp") or record.get("time")),
        "source_ip": str(record.get("source_ip") or record.get("ip") or "unknown").strip(),
        "username": str(record.get("username") or record.get("user") or "unknown").strip(),
        "event_type": event,
        "status": status,
        "path": str(record.get("path") or record.get("url") or "").strip(),
        "raw": json.dumps(record, ensure_ascii=False, default=str),
        "failed": failed,
    }


def parse_line(line: str) -> dict[str, Any] | None:
    text = line.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return normalize_record(parsed)
    except json.JSONDecodeError:
        pass

    match = APACHE_RE.match(text)
    if match:
        groups = match.groupdict()
        return normalize_record({
            "timestamp": groups["time"],
            "ip": groups["ip"],
            "event_type": "http_request",
            "status": groups["status"],
            "path": groups["path"],
        })

    match = AUTH_RE.match(text)
    if match:
        groups = match.groupdict()
        event = groups["event"].lower()
        ip_match = AUTH_IP_RE.search(text) or AUTH_RHOST_RE.search(text)
        user_match = AUTH_USER_RE.search(text) or AUTH_LOG_USER_RE.search(text)
        return normalize_record({
            "timestamp": groups["time"],
            "ip": ip_match.group("ip") if ip_match else None,
            "username": user_match.group("user") if user_match else None,
            "event_type": "authentication_failure" if "failed" in event or "failure" in event else "authentication_success",
            "failed": "failed" in event or "failure" in event,
        })
    return None


def parse_log(content: str) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    skipped = 0
    for line in content.splitlines():
        record = parse_line(line)
        if record is None:
            if line.strip():
                skipped += 1
            continue
        records.append(record)
    return records, skipped
