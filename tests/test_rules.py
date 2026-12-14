"""Tests for the detection rules and the end-to-end pipeline."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc_logon_detect.baseline import Baseline
from soc_logon_detect.cli import main
from soc_logon_detect.parser import (
    EVENT_EXPLICIT_CREDS,
    EVENT_FAILURE,
    EVENT_SUCCESS,
    LogonEvent,
    load_events,
)
from soc_logon_detect.report import render_markdown
from soc_logon_detect.rules import (
    RuleConfig,
    detect_brute_force,
    detect_explicit_credentials,
    detect_lateral_movement,
    detect_new_external_source,
    detect_off_hours_logons,
    detect_service_account_interactive,
    detect_success_after_failures,
    highest_severity,
    run_all,
)

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "logons.json"
BASE = datetime(2026, 12, 14, 9, 0, 0, tzinfo=timezone.utc)


def ev(
    *,
    minutes: int = 0,
    seconds: int = 0,
    event_id: int = EVENT_SUCCESS,
    user: str = "a.patel",
    computer: str = "WKS-014",
    logon_type: int = 2,
    source_ip: str = "10.20.4.31",
    process: str = "",
) -> LogonEvent:
    return LogonEvent(
        timestamp=BASE + timedelta(minutes=minutes, seconds=seconds),
        event_id=event_id,
        user=user,
        computer=computer,
        logon_type=logon_type,
        source_ip=source_ip,
        process=process,
    )


def failures(
    count: int, *, user: str = "victim", source_ip: str = "203.0.113.44"
) -> list[LogonEvent]:
    return [
        ev(event_id=EVENT_FAILURE, user=user, source_ip=source_ip, logon_type=3, minutes=i)
        for i in range(count)
    ]


# ------------------------------------------------------------------ SEC-001


def test_brute_force_fires_at_threshold():
    config = RuleConfig(brute_threshold=5, brute_window_minutes=10)
    findings = detect_brute_force(failures(5), config)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-001"
    assert findings[0].event_count == 5


def test_brute_force_below_threshold_is_quiet():
    config = RuleConfig(brute_threshold=5, brute_window_minutes=10)
    assert detect_brute_force(failures(3), config) == []


def test_brute_force_ignores_failures_spread_beyond_window():
    config = RuleConfig(brute_threshold=3, brute_window_minutes=5)
    spread = [ev(event_id=EVENT_FAILURE, minutes=i * 10) for i in range(3)]
    assert detect_brute_force(spread, config) == []


def test_brute_force_groups_by_source():
    config = RuleConfig(brute_threshold=3, brute_window_minutes=10)
    events = failures(3, source_ip="203.0.113.44") + failures(3, source_ip="198.51.100.9")
    findings = detect_brute_force(events, config)
    assert len(findings) == 2
    assert {f.entity for f in findings} == {
        "victim <- 203.0.113.44",
        "victim <- 198.51.100.9",
    }


# ------------------------------------------------------------------ SEC-002


def test_success_after_failures_is_critical():
    config = RuleConfig(brute_threshold=5, success_after_failures_minutes=15)
    events = failures(5) + [ev(event_id=EVENT_SUCCESS, user="victim", logon_type=3, minutes=6)]
    findings = detect_success_after_failures(events, config)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-002"
    assert findings[0].severity == "critical"


def test_success_too_late_does_not_fire():
    config = RuleConfig(brute_threshold=5, success_after_failures_minutes=15)
    events = failures(5) + [ev(event_id=EVENT_SUCCESS, user="victim", logon_type=3, minutes=40)]
    assert detect_success_after_failures(events, config) == []


def test_success_without_failures_does_not_fire():
    config = RuleConfig(brute_threshold=5)
    assert detect_success_after_failures([ev()], config) == []


# ------------------------------------------------------------------ SEC-003


def test_off_hours_logon_fires_and_excludes_service_accounts():
    config = RuleConfig(business_hours_start=7, business_hours_end=21)
    night = datetime(2026, 12, 14, 22, 30, tzinfo=timezone.utc)
    human = LogonEvent(night, EVENT_SUCCESS, "m.rao", "WKS-019", 10, "10.20.4.77")
    service = LogonEvent(night, EVENT_SUCCESS, "svc_backup", "SRV-FS01", 2, "::1")
    baseline = Baseline.from_events([human, service])
    findings = detect_off_hours_logons([human, service], baseline, config)
    assert len(findings) == 1
    assert findings[0].entity == "m.rao on WKS-019"
    assert "svc_backup" in baseline.service_accounts


def test_business_hours_logon_is_quiet():
    config = RuleConfig(business_hours_start=7, business_hours_end=21)
    day = LogonEvent(
        datetime(2026, 12, 14, 8, 12, tzinfo=timezone.utc), EVENT_SUCCESS, "a.patel", "WKS-014", 2
    )
    baseline = Baseline.from_events([day])
    assert detect_off_hours_logons([day], baseline, config) == []


# ------------------------------------------------------------------ SEC-004


def test_new_external_source_fires_for_internal_user():
    config = RuleConfig()
    internal = ev(minutes=0, logon_type=2, source_ip="10.20.4.55")
    external = ev(minutes=30, logon_type=3, source_ip="198.51.100.7", computer="SRV-APP01")
    baseline = Baseline.from_events([internal, external])
    findings = detect_new_external_source([internal, external], baseline, config)
    assert len(findings) == 1
    assert findings[0].entity == "a.patel <- 198.51.100.7"


def test_new_external_source_skips_public_only_user():
    config = RuleConfig()
    external = ev(minutes=30, logon_type=3, source_ip="203.0.113.44")
    baseline = Baseline.from_events([external])
    assert detect_new_external_source([external], baseline, config) == []


def test_new_external_source_only_fires_once_per_address():
    config = RuleConfig()
    internal = ev(minutes=0, logon_type=2, source_ip="10.20.4.55")
    first = ev(minutes=10, logon_type=3, source_ip="198.51.100.7")
    second = ev(minutes=20, logon_type=3, source_ip="198.51.100.7")
    baseline = Baseline.from_events([internal, first, second])
    findings = detect_new_external_source([internal, first, second], baseline, config)
    assert len(findings) == 1


def test_private_source_is_not_external():
    config = RuleConfig()
    internal = ev(minutes=0, logon_type=2, source_ip="10.20.4.55")
    other_internal = ev(minutes=10, logon_type=3, source_ip="10.20.4.99")
    baseline = Baseline.from_events([internal, other_internal])
    assert detect_new_external_source([internal, other_internal], baseline, config) == []


# ------------------------------------------------------------------ SEC-005


def test_explicit_credentials_escalates_for_movement_tooling():
    events = [
        ev(event_id=EVENT_EXPLICIT_CREDS, process="C:\\Windows\\System32\\runas.exe"),
        ev(event_id=EVENT_EXPLICIT_CREDS, process="C:\\Program Files\\App\\app.exe", minutes=1),
    ]
    findings = detect_explicit_credentials(events)
    assert [f.severity for f in findings] == ["high", "medium"]


# ------------------------------------------------------------------ SEC-006


def test_lateral_movement_counts_distinct_hosts():
    config = RuleConfig(lateral_min_hosts=3, lateral_window_hours=24)
    events = [
        ev(minutes=0, logon_type=3, computer="WKS-014"),
        ev(minutes=7, logon_type=3, computer="WKS-022"),
        ev(minutes=26, logon_type=3, computer="SRV-FS01"),
    ]
    findings = detect_lateral_movement(events, config)
    assert len(findings) == 1
    assert findings[0].event_count == 3


def test_lateral_movement_same_host_repeatedly_is_quiet():
    config = RuleConfig(lateral_min_hosts=3, lateral_window_hours=24)
    events = [ev(minutes=i * 5, logon_type=3, computer="WKS-014") for i in range(5)]
    assert detect_lateral_movement(events, config) == []


def test_lateral_movement_outside_window_is_quiet():
    config = RuleConfig(lateral_min_hosts=3, lateral_window_hours=2)
    events = [
        ev(minutes=0, logon_type=3, computer="WKS-014"),
        ev(minutes=180, logon_type=3, computer="WKS-022"),
        ev(minutes=360, logon_type=3, computer="SRV-FS01"),
    ]
    assert detect_lateral_movement(events, config) == []


# ------------------------------------------------------------------ SEC-007


def test_service_account_interactive_session_fires():
    event = ev(event_id=EVENT_SUCCESS, user="svc_backup", computer="SRV-FS01", logon_type=2)
    baseline = Baseline.from_events([event])
    findings = detect_service_account_interactive([event], baseline)
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_service_account_network_session_is_quiet():
    event = ev(event_id=EVENT_SUCCESS, user="svc_backup", logon_type=3)
    baseline = Baseline.from_events([event])
    assert detect_service_account_interactive([event], baseline) == []


# ------------------------------------------------------------------ integration


@pytest.fixture(scope="module")
def sample_findings():
    events, stats = load_events([SAMPLE])
    baseline = Baseline.from_events(events)
    return run_all(events, baseline, RuleConfig()), events, stats


def test_sample_data_produces_expected_findings(sample_findings):
    findings, events, stats = sample_findings
    assert stats["loaded"] == 31
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
    assert counts == {
        "SEC-001": 2,
        "SEC-002": 1,
        "SEC-003": 1,
        "SEC-004": 1,
        "SEC-005": 2,
        "SEC-006": 1,
        "SEC-007": 1,
    }
    assert highest_severity(findings) == "critical"


def test_findings_are_sorted_by_severity(sample_findings):
    findings, _, _ = sample_findings
    assert findings[0].rule_id == "SEC-002"
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    severities = [order[f.severity] for f in findings]
    assert severities == sorted(severities, reverse=True)


def test_markdown_report_has_expected_sections(sample_findings):
    findings, events, stats = sample_findings
    markdown = render_markdown(
        findings, inputs=[str(SAMPLE)], event_count=len(events), load_stats=stats
    )
    assert "# Windows logon anomaly report" in markdown
    assert "## Severity summary" in markdown
    assert "### 1. SEC-002" in markdown
    assert "## Detection catalogue" in markdown
    assert "| critical | 1 |" in markdown


def test_cli_writes_outputs_and_sets_exit_code(tmp_path: Path):
    exit_code = main(
        [str(SAMPLE), "--output", str(tmp_path), "--fail-on", "critical", "--quiet"]
    )
    assert exit_code == 1
    payload = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    assert payload["highest_severity"] == "critical"
    assert len(payload["findings"]) == 9
    assert (tmp_path / "report.md").exists()


def test_cli_returns_zero_when_below_threshold(tmp_path: Path):
    exit_code = main([str(SAMPLE), "--output", str(tmp_path), "--fail-on", "none", "--quiet"])
    assert exit_code == 0


def test_cli_rejects_bad_business_hours(sample_findings, tmp_path: Path):
    with pytest.raises(SystemExit):
        main([str(SAMPLE), "--business-hours", "21-7", "--output", str(tmp_path)])


def test_cli_honours_service_account_override(tmp_path: Path):
    csv_path = tmp_path / "custom.csv"
    csv_path.write_text(
        "EventID,TimeCreated,TargetUserName,Computer,LogonType,IpAddress\n"
        "4624,2026-12-14T23:10:00Z,report_runner,WKS-050,2,10.20.4.90\n",
        encoding="utf-8",
    )
    exit_code = main(
        [
            str(csv_path),
            "--output",
            str(tmp_path / "out"),
            "--service-account",
            "report_runner",
            "--fail-on",
            "none",
            "--quiet",
        ]
    )
    assert exit_code == 0
    payload = json.loads((tmp_path / "out" / "findings.json").read_text(encoding="utf-8"))
    # Off-hours suppression applies (SEC-003 quiet) but an interactive logon by a
    # declared service account is exactly what SEC-007 exists to catch.
    assert [f["rule_id"] for f in payload["findings"]] == ["SEC-007"]
