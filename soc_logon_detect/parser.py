"""Normalise Windows logon telemetry into typed, validated events.

Supports JSON (a list, or an object with an ``events`` key) and CSV exports such
as ``wevtutil qe Security /f:csv`` or ``Get-WinEvent | Export-Csv``. Column names
are normalised, so common real-world exports parse without manual editing.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

EVENT_SUCCESS = 4624
EVENT_FAILURE = 4625
EVENT_EXPLICIT_CREDS = 4648
EVENT_PRIVILEGES = 4672
EVENT_LOGOFF = 4634

SUPPORTED_EVENTS = frozenset(
    {EVENT_SUCCESS, EVENT_FAILURE, EVENT_EXPLICIT_CREDS, EVENT_PRIVILEGES, EVENT_LOGOFF}
)

#: Logon types that require an operator at a keyboard or a remote desktop session.
INTERACTIVE_TYPES = frozenset({2, 10, 11, 12})

_FIELD_ALIASES = {
    "event_id": ("event_id", "eventid", "event_code", "id", "event"),
    "timestamp": (
        "timestamp",
        "time",
        "time_created",
        "timecreated",
        "datetime",
        "date",
        "utc_time",
    ),
    "user": (
        "user",
        "target_user_name",
        "targetusername",
        "username",
        "account_name",
        "account",
        "subject_user_name",
    ),
    "computer": (
        "computer",
        "computer_name",
        "computername",
        "host",
        "machine",
        "workstation_name",
    ),
    "logon_type": ("logon_type", "logontype", "logon_type_id", "type"),
    "source_ip": ("source_ip", "ip_address", "ipaddress", "source_ip_address", "ip"),
    "status": ("status", "sub_status", "result", "outcome"),
    "process": ("process", "process_name", "processname", "image", "image_path"),
}

_ALIAS_LOOKUP = {
    alias: canonical for canonical, aliases in _FIELD_ALIASES.items() for alias in aliases
}

# Windows timestamps carry 7 fractional digits; datetime supports 6.
_LONG_FRACTION_RE = re.compile(r"(\.\d{6})\d+")

_FALLBACK_TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)

_PLACEHOLDER_VALUES = frozenset({"", "-", "n/a", "none", "null", "unknown"})

#: Address space treated as "inside the estate". Everything else is external.
#: Note: the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
#: are deliberately NOT listed, so that sample and test data behaves like real
#: routable traffic. ``ipaddress.is_private`` is not used directly because it
#: also reports documentation and IETF-reserved ranges as private, which would
#: silently disable external-source detection.
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)

MACHINE_ACCOUNT_SUFFIX = "$"
_SERVICE_ACCOUNT_RE = re.compile(r"^(svc|srv|sa|service|app|sql)[-_.]?", re.IGNORECASE)


class ParseError(ValueError):
    """Raised when a record cannot be interpreted."""


def normalise_key(key: object) -> str | None:
    """Map a raw field name to its canonical name, or ``None`` if unknown."""
    cleaned = re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")
    return _ALIAS_LOOKUP.get(cleaned)


def parse_timestamp(raw: object) -> datetime:
    """Parse a timestamp in any common export format, returned as aware UTC."""
    if isinstance(raw, datetime):
        parsed = raw
    else:
        text = str(raw).strip()
        if not text:
            raise ParseError("empty timestamp")
        text = _LONG_FRACTION_RE.sub(r"\1", text)
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            for fmt in _FALLBACK_TIME_FORMATS:
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            else:
                raise ParseError(f"unrecognised timestamp: {raw!r}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class LogonEvent:
    """A single normalised Windows logon event."""

    timestamp: datetime
    event_id: int
    user: str
    computer: str
    logon_type: int = 0
    source_ip: str = ""
    status: str = ""
    process: str = ""

    @property
    def hour_utc(self) -> int:
        return self.timestamp.hour

    @property
    def is_failure(self) -> bool:
        return self.event_id == EVENT_FAILURE

    @property
    def is_success(self) -> bool:
        return self.event_id == EVENT_SUCCESS

    @property
    def is_interactive(self) -> bool:
        return self.logon_type in INTERACTIVE_TYPES

    @property
    def is_network(self) -> bool:
        return self.logon_type == 3

    def summary(self) -> str:
        parts = [self.timestamp.isoformat(), str(self.event_id), self.user or "UNKNOWN"]
        if self.computer:
            parts.append(f"on {self.computer}")
        if self.logon_type:
            parts.append(f"type {self.logon_type}")
        if self.source_ip:
            parts.append(f"from {self.source_ip}")
        if self.process:
            parts.append(f"via {self.process}")
        return " ".join(parts)


def _coerce_int(value: object) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in _PLACEHOLDER_VALUES:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _clean(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text.lower() in _PLACEHOLDER_VALUES else text


def is_machine_account(user: str) -> bool:
    return user.endswith(MACHINE_ACCOUNT_SUFFIX)


def is_service_account(user: str) -> bool:
    return bool(_SERVICE_ACCOUNT_RE.match(user)) or is_machine_account(user)


def is_placeholder_ip(value: str) -> bool:
    if not value:
        return True
    lowered = value.lower()
    return lowered in _PLACEHOLDER_VALUES or lowered in {"::1", "127.0.0.1", "0.0.0.0"}


def is_public_ip(value: str) -> bool:
    """True only for addresses outside the internal estate. Never raises."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.is_multicast or address.is_unspecified:
        return False
    return not any(address in network for network in _INTERNAL_NETWORKS)


def build_event(record: Mapping[str, object]) -> LogonEvent | None:
    """Convert one raw record into a :class:`LogonEvent`.

    Returns ``None`` for events outside the analysed set (e.g. 4688) so callers
    can feed whole exports in without pre-filtering.
    """
    normalised: dict[str, object] = {}
    for raw_key, value in record.items():
        canonical = normalise_key(raw_key)
        if canonical is None:
            continue
        if canonical not in normalised or normalised[canonical] in ("", None):
            normalised[canonical] = value

    event_id = _coerce_int(normalised.get("event_id"))
    if event_id is None or event_id not in SUPPORTED_EVENTS:
        return None

    timestamp = parse_timestamp(normalised.get("timestamp"))
    user = _clean(normalised.get("user")) or "UNKNOWN"
    logon_type = _coerce_int(normalised.get("logon_type")) or 0

    return LogonEvent(
        timestamp=timestamp,
        event_id=event_id,
        user=user,
        computer=_clean(normalised.get("computer")),
        logon_type=logon_type,
        source_ip=_clean(normalised.get("source_ip")),
        status=_clean(normalised.get("status")),
        process=_clean(normalised.get("process")),
    )


def _iter_json_records(path: Path) -> Iterator[Mapping[str, object]]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(payload, dict):
        for key in ("events", "Events", "records", "Records", "data", "items"):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                payload = candidate
                break
        else:
            payload = [payload]
    if not isinstance(payload, list):
        raise ParseError(f"{path}: expected a JSON list or an object containing 'events'")
    for item in payload:
        if isinstance(item, dict):
            yield item


def _iter_csv_records(path: Path) -> Iterator[Mapping[str, object]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        yield from csv.DictReader(handle, dialect=dialect)


def load_events(paths: Sequence[str | Path]) -> tuple[list[LogonEvent], dict[str, int]]:
    """Load and de-duplicate events from files or directories.

    Returns the sorted event list plus counters describing what was processed.
    """
    stats: Counter[str] = Counter()
    events: dict[tuple, LogonEvent] = {}
    files: list[Path] = []

    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            files.extend(sorted(p for p in path.iterdir() if p.suffix.lower() in {".json", ".csv"}))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"input not found: {path}")

    if not files:
        raise FileNotFoundError("no .json or .csv inputs found")

    for path in files:
        stats["files"] += 1
        suffix = path.suffix.lower()
        records = _iter_json_records(path) if suffix == ".json" else _iter_csv_records(path)
        for record in records:
            stats["records"] += 1
            try:
                event = build_event(record)
            except ParseError:
                stats["skipped_invalid"] += 1
                stats[f"invalid::{path.name}"] += 1
                continue
            if event is None:
                stats["skipped_unsupported"] += 1
                continue
            key = (
                event.timestamp,
                event.event_id,
                event.user,
                event.computer,
                event.logon_type,
                event.source_ip,
            )
            if key in events:
                stats["skipped_duplicate"] += 1
                continue
            events[key] = event
            stats["loaded"] += 1

    return sorted(events.values(), key=lambda e: e.timestamp), dict(stats)
