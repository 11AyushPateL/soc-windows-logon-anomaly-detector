"""Tests for event parsing and normalisation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from soc_logon_detect.parser import (
    EVENT_FAILURE,
    EVENT_SUCCESS,
    ParseError,
    build_event,
    is_machine_account,
    is_placeholder_ip,
    is_public_ip,
    is_service_account,
    load_events,
    normalise_key,
    parse_timestamp,
)

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "logons.json"


def test_normalise_key_maps_export_variants():
    assert normalise_key("EventID") == "event_id"
    assert normalise_key("TimeCreated") == "timestamp"
    assert normalise_key("TargetUserName") == "user"
    assert normalise_key("IpAddress") == "source_ip"
    assert normalise_key("Process Name") == "process"
    assert normalise_key("SomethingElse") is None


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2026-12-14T08:12:31Z", datetime(2026, 12, 14, 8, 12, 31, tzinfo=timezone.utc)),
        (
            "2026-12-14T08:12:31.1234567Z",
            datetime(2026, 12, 14, 8, 12, 31, 123456, tzinfo=timezone.utc),
        ),
        (
            "2026-12-14T10:12:31+02:00",
            datetime(2026, 12, 14, 8, 12, 31, tzinfo=timezone.utc),
        ),
        ("2026-12-14 08:12:31", datetime(2026, 12, 14, 8, 12, 31, tzinfo=timezone.utc)),
    ],
)
def test_parse_timestamp_variants(raw, expected):
    assert parse_timestamp(raw) == expected


def test_parse_timestamp_rejects_nonsense():
    with pytest.raises(ParseError):
        parse_timestamp("not-a-date")
    with pytest.raises(ParseError):
        parse_timestamp("")


def test_build_event_normalises_aliases():
    event = build_event(
        {
            "EventID": 4624,
            "TimeCreated": "2026-12-14T08:12:31Z",
            "TargetUserName": "a.patel",
            "Computer": "WKS-014",
            "LogonType": "10",
            "IpAddress": "10.20.4.31",
        }
    )
    assert event is not None
    assert event.event_id == EVENT_SUCCESS
    assert event.user == "a.patel"
    assert event.computer == "WKS-014"
    assert event.logon_type == 10
    assert event.is_interactive is True


def test_build_event_ignores_unsupported_events():
    assert build_event({"EventID": 4688, "TimeCreated": "2026-12-14T08:12:31Z"}) is None


def test_build_event_requires_valid_timestamp():
    with pytest.raises(ParseError):
        build_event({"EventID": 4625, "TimeCreated": "yesterday"})


def test_placeholder_and_public_ip_classification():
    assert is_placeholder_ip("") is True
    assert is_placeholder_ip("-") is True
    assert is_placeholder_ip("::1") is True
    assert is_placeholder_ip("10.20.4.31") is False
    assert is_public_ip("203.0.113.44") is True  # TEST-NET-3, treated as routable here
    assert is_public_ip("10.20.4.31") is False
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("not-an-ip") is False


def test_account_classification():
    assert is_machine_account("WKS-014$") is True
    assert is_machine_account("a.patel") is False
    assert is_service_account("svc_backup") is True
    assert is_service_account("SRV_backup") is True
    assert is_service_account("WKS-014$") is True
    assert is_service_account("m.rao") is False


def test_load_events_from_sample():
    events, stats = load_events([SAMPLE])
    assert stats["files"] == 1
    assert stats["loaded"] == len(events) == 31
    assert stats.get("skipped_unsupported", 0) == 0
    assert all(e.event_id != EVENT_FAILURE or e.status for e in events if e.is_failure)
    assert events == sorted(events, key=lambda e: e.timestamp)


def test_load_events_deduplicates_identical_records(tmp_path: Path):
    duplicate_csv = tmp_path / "dup.csv"
    duplicate_csv.write_text(
        "EventID,TimeCreated,TargetUserName,Computer,LogonType,IpAddress\n"
        "4625,2026-12-14T03:10:04Z,administrator,SRV-DC01,3,198.51.100.23\n"
        "4625,2026-12-14T03:10:04Z,administrator,SRV-DC01,3,198.51.100.23\n",
        encoding="utf-8",
    )
    events, stats = load_events([duplicate_csv])
    assert len(events) == 1
    assert stats["skipped_duplicate"] == 1


def test_load_events_skips_invalid_rows_without_aborting(tmp_path: Path):
    mixed = tmp_path / "mixed.json"
    mixed.write_text(
        '[{"EventID": 4624, "TimeCreated": "2026-12-14T08:00:00Z", "TargetUserName": "a.patel"},'
        ' {"EventID": 4624, "TimeCreated": "garbage", "TargetUserName": "b.patel"}]',
        encoding="utf-8",
    )
    events, stats = load_events([mixed])
    assert len(events) == 1
    assert stats["skipped_invalid"] == 1


def test_load_events_missing_path():
    with pytest.raises(FileNotFoundError):
        load_events(["definitely/not/here.json"])
