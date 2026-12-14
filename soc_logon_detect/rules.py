"""Detection rules evaluated over normalised logon telemetry.

Every rule is pure: it takes events (and optionally a baseline) and returns
findings. No IO, no globals, no clock reads, so results are reproducible and
unit-testable.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from .baseline import Baseline
from .parser import (
    EVENT_EXPLICIT_CREDS,
    EVENT_FAILURE,
    EVENT_SUCCESS,
    LogonEvent,
    is_machine_account,
    is_placeholder_ip,
    is_public_ip,
)

SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Processes that make a 4648 worth treating as high signal rather than noise.
SENSITIVE_LAUNCHERS = frozenset(
    {
        "runas.exe",
        "mstsc.exe",
        "psexec.exe",
        "psexesvc.exe",
        "wmic.exe",
        "winrs.exe",
        "powershell.exe",
        "pwsh.exe",
        "net.exe",
        "schtasks.exe",
    }
)


@dataclass(frozen=True, slots=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    mitre: tuple[str, ...]
    description: str
    recommendation: str


RULE_CATALOGUE: dict[str, RuleMeta] = {
    "SEC-001": RuleMeta(
        rule_id="SEC-001",
        title="Password brute force burst",
        severity="high",
        mitre=("T1110.001", "T1110.003"),
        description=(
            "Repeated 4625 failures for the same account from the same source inside a "
            "short window, consistent with online password guessing."
        ),
        recommendation=(
            "Confirm the source host or IP is owned by the organisation; if not, block it "
            "at the perimeter and reset the targeted account if any attempt may have "
            "succeeded. Enable account lockout thresholds and MFA on the account."
        ),
    ),
    "SEC-002": RuleMeta(
        rule_id="SEC-002",
        title="Successful logon immediately after failure burst",
        severity="critical",
        mitre=("T1110.001", "T1078"),
        description=(
            "A 4624 success follows a cluster of 4625 failures for the same account. This is "
            "the strongest single indicator that a guessed password was accepted."
        ),
        recommendation=(
            "Treat as a probable credential compromise: reset the password, revoke sessions "
            "and refresh tokens, review all activity from the source IP, and preserve the "
            "logon events as evidence before any account remediation."
        ),
    ),
    "SEC-003": RuleMeta(
        rule_id="SEC-003",
        title="Human logon outside business hours",
        severity="medium",
        mitre=("T1078",),
        description=(
            "Interactive or RDP logon by a named (non-service) account outside the configured "
            "business-hours window defined in UTC."
        ),
        recommendation=(
            "Confirm with the account owner whether the session was expected. If not, review "
            "process creation and file access for that session, and check for other off-hours "
            "activity by the same account."
        ),
    ),
    "SEC-004": RuleMeta(
        rule_id="SEC-004",
        title="Network logon from a previously unseen public IP",
        severity="high",
        mitre=("T1078", "T1133"),
        description=(
            "A type 3 (network) logon succeeded from a globally routable address not "
            "previously associated with that account in the evidence set."
        ),
        recommendation=(
            "Validate the address against VPN, mail-gateway, and travel records. If "
            "unexplained, contain the account and review what it accessed from that address."
        ),
    ),
    "SEC-005": RuleMeta(
        rule_id="SEC-005",
        title="Explicit credential use (4648)",
        severity="high",
        mitre=("T1078", "T1021.001", "T1059.001"),
        description=(
            "Credentials were explicitly supplied to a new logon. Legitimate for admin "
            "tooling, but also the standard signature of lateral movement with recovered "
            "credentials."
        ),
        recommendation=(
            "Identify the operator and the change ticket. Correlate the launching process "
            "with parent process, command line, and destination host. Repeated 4648 from a "
            "workstation to servers is a common lateral-movement pattern."
        ),
    ),
    "SEC-006": RuleMeta(
        rule_id="SEC-006",
        title="Network logons to multiple hosts (lateral movement heuristic)",
        severity="high",
        mitre=("T1021.002", "T1570"),
        description=(
            "One account produced type 3 logons on several distinct computers inside a "
            "rolling window, consistent with SMB or admin-share propagation."
        ),
        recommendation=(
            "Map the account's expected server footprint from its role. Compare the observed "
            "host list, then check for service creation, scheduled task creation, or file "
            "copies on those hosts."
        ),
    ),
    "SEC-007": RuleMeta(
        rule_id="SEC-007",
        title="Service or machine account used interactively",
        severity="high",
        mitre=("T1078.002", "T1078.001"),
        description=(
            "A service-pattern or machine account performed an interactive or RDP logon. "
            "These accounts are meant to run services only, so a human session indicates "
            "credential misuse or a misconfigured service."
        ),
        recommendation=(
            "Determine whether a human used the account. If so, rotate the credential, "
            "restrict the account's logon rights to 'Log on as a service', and review what "
            "the session executed."
        ),
    ),
}


@dataclass(slots=True)
class RuleConfig:
    """Tunables. Defaults are deliberately conservative; see README for guidance."""

    brute_threshold: int = 5
    brute_window_minutes: int = 10
    success_after_failures_minutes: int = 15
    business_hours_start: int = 7
    business_hours_end: int = 21
    lateral_min_hosts: int = 3
    lateral_window_hours: int = 24
    off_hours_min_events: int = 1


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    mitre: tuple[str, ...]
    entity: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    evidence: list[str]
    recommendation: str

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre": list(self.mitre),
            "entity": self.entity,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "duration_seconds": int((self.last_seen - self.first_seen).total_seconds()),
            "event_count": self.event_count,
            "evidence": list(self.evidence),
            "recommendation": self.recommendation,
        }


def _evidence_lines(events: Iterable[LogonEvent], limit: int = 6) -> list[str]:
    lines = [event.summary() for event in list(events)[:limit]]
    return lines


def _make_finding(rule_id: str, entity: str, events: Sequence[LogonEvent], **overrides) -> Finding:
    meta = RULE_CATALOGUE[rule_id]
    ordered = sorted(events, key=lambda e: e.timestamp)
    return Finding(
        rule_id=rule_id,
        title=overrides.get("title", meta.title),
        severity=overrides.get("severity", meta.severity),
        mitre=meta.mitre,
        entity=entity,
        first_seen=ordered[0].timestamp,
        last_seen=ordered[-1].timestamp,
        event_count=len(ordered),
        evidence=_evidence_lines(ordered),
        recommendation=meta.recommendation,
    )


def detect_brute_force(
    events: Sequence[LogonEvent], config: RuleConfig
) -> list[Finding]:
    """SEC-001: threshold failures per (account, source) inside a sliding window."""
    if config.brute_threshold <= 0:
        return []
    window = timedelta(minutes=config.brute_window_minutes)
    buckets: dict[tuple[str, str], list[LogonEvent]] = defaultdict(list)
    for event in events:
        if event.is_failure:
            buckets[(event.user, event.source_ip or "unattributed")].append(event)

    findings: list[Finding] = []
    for (user, source), group in buckets.items():
        group.sort(key=lambda e: e.timestamp)
        left = 0
        best: list[LogonEvent] = []
        for right, current in enumerate(group):
            while current.timestamp - group[left].timestamp > window:
                left += 1
            size = right - left + 1
            if size >= config.brute_threshold and size > len(best):
                best = group[left : right + 1]
        if best:
            findings.append(
                _make_finding("SEC-001", f"{user} <- {source}", best)
            )
    return findings


def detect_success_after_failures(
    events: Sequence[LogonEvent], config: RuleConfig
) -> list[Finding]:
    """SEC-002: a success shortly after enough failures for the same account."""
    if config.brute_threshold <= 0:
        return []
    window = timedelta(minutes=config.success_after_failures_minutes)
    by_user: dict[str, list[LogonEvent]] = defaultdict(list)
    for event in events:
        if event.user and event.event_id in (EVENT_FAILURE, EVENT_SUCCESS):
            by_user[event.user].append(event)

    findings: list[Finding] = []
    for user, group in by_user.items():
        group.sort(key=lambda e: e.timestamp)
        failure_times = [e.timestamp for e in group if e.is_failure]
        if len(failure_times) < config.brute_threshold:
            continue
        for index, event in enumerate(group):
            if not event.is_success:
                continue
            start = event.timestamp - window
            close_failures = bisect_right(failure_times, event.timestamp) - bisect_left(
                failure_times, start
            )
            if close_failures < config.brute_threshold:
                continue
            preceding = [
                e for e in group[:index] if e.is_failure and e.timestamp >= start
            ]
            findings.append(
                _make_finding(
                    "SEC-002",
                    user,
                    preceding + [event],
                    severity="critical",
                )
            )
            break
    return findings


def detect_off_hours_logons(
    events: Sequence[LogonEvent], baseline: Baseline, config: RuleConfig
) -> list[Finding]:
    """SEC-003: interactive logon by a human account outside business hours (UTC)."""
    grouped: dict[tuple[str, str], list[LogonEvent]] = defaultdict(list)
    for event in events:
        if not event.is_success or not event.is_interactive or not event.user:
            continue
        if baseline.is_service_account(event.user) or is_machine_account(event.user):
            continue
        if config.business_hours_start <= event.hour_utc < config.business_hours_end:
            continue
        grouped[(event.user, event.computer or "unknown-host")].append(event)

    findings: list[Finding] = []
    for (user, host), group in grouped.items():
        if len(group) < config.off_hours_min_events:
            continue
        findings.append(_make_finding("SEC-003", f"{user} on {host}", group))
    return findings


def detect_new_external_source(
    events: Sequence[LogonEvent], baseline: Baseline, config: RuleConfig
) -> list[Finding]:
    """SEC-004: internal-only account seen for the first time from a public IP.

    Scope is deliberately narrow to control false positives: the account must have
    an established internal footprint (at least one successful logon from a private
    address) and then produce a network logon from a public address that has not
    appeared earlier in the timeline for that account. Accounts that only ever
    authenticate from public addresses (mobile workers, VPN egress) are skipped,
    because "first seen" carries no signal for them. This limitation is documented
    in docs/detection-catalogue.md.
    """
    internal_users = {
        user
        for user, ips in baseline.user_source_ips.items()
        if any(not is_public_ip(ip) and not is_placeholder_ip(ip) for ip in ips)
    }
    # Seed only the internal footprint; public addresses are learned chronologically
    # so that the first external appearance is not hidden by the baseline itself.
    seen: dict[str, set[str]] = {
        user: {ip for ip in ips if not is_public_ip(ip)}
        for user, ips in baseline.user_source_ips.items()
    }
    findings: list[Finding] = []

    for event in sorted(events, key=lambda e: e.timestamp):
        if not event.is_success or not event.user:
            continue
        ip = event.source_ip
        if is_placeholder_ip(ip):
            continue
        known = seen.setdefault(event.user, set())
        if (
            event.is_network
            and is_public_ip(ip)
            and ip not in known
            and event.user in internal_users
        ):
            findings.append(_make_finding("SEC-004", f"{event.user} <- {ip}", [event]))
        known.add(ip)
    return findings


def detect_explicit_credentials(events: Sequence[LogonEvent]) -> list[Finding]:
    """SEC-005: any 4648, severity escalated for known movement tooling."""
    findings: list[Finding] = []
    for event in events:
        if event.event_id != EVENT_EXPLICIT_CREDS:
            continue
        process_name = event.process.rsplit("\\", 1)[-1].lower()
        severity = "high" if process_name in SENSITIVE_LAUNCHERS else "medium"
        entity = f"{event.user} -> {event.computer or 'unknown-host'}"
        if process_name:
            entity = f"{entity} ({process_name})"
        findings.append(
            _make_finding("SEC-005", entity, [event], severity=severity)
        )
    return findings


def detect_lateral_movement(
    events: Sequence[LogonEvent], config: RuleConfig
) -> list[Finding]:
    """SEC-006: type 3 successes on many distinct hosts inside a rolling window."""
    if config.lateral_min_hosts <= 1:
        return []
    window = timedelta(hours=config.lateral_window_hours)
    by_user: dict[str, list[LogonEvent]] = defaultdict(list)
    for event in events:
        if event.is_success and event.is_network and event.user and event.computer:
            by_user[event.user].append(event)

    findings: list[Finding] = []
    for user, group in by_user.items():
        if len(group) < config.lateral_min_hosts:
            continue
        group.sort(key=lambda e: e.timestamp)
        host_counts: dict[str, int] = defaultdict(int)
        left = 0
        best: tuple[LogonEvent, LogonEvent] | None = None
        best_hosts = 0
        for current in group:
            host_counts[current.computer] += 1
            while current.timestamp - group[left].timestamp > window:
                left_host = group[left].computer
                host_counts[left_host] -= 1
                if host_counts[left_host] <= 0:
                    del host_counts[left_host]
                left += 1
            if len(host_counts) >= config.lateral_min_hosts and len(host_counts) > best_hosts:
                best = (group[left], current)
                best_hosts = len(host_counts)
        if best is not None:
            span = [e for e in group if best[0].timestamp <= e.timestamp <= best[1].timestamp]
            findings.append(_make_finding("SEC-006", user, span))
    return findings


def detect_service_account_interactive(
    events: Sequence[LogonEvent], baseline: Baseline
) -> list[Finding]:
    """SEC-007: service or machine account with an interactive session."""
    findings: list[Finding] = []
    for event in events:
        if not event.is_success or not event.is_interactive or not event.user:
            continue
        if not (baseline.is_service_account(event.user) or is_machine_account(event.user)):
            continue
        findings.append(
            _make_finding("SEC-007", f"{event.user} on {event.computer or 'unknown-host'}", [event])
        )
    return findings


def run_all(
    events: Sequence[LogonEvent],
    baseline: Baseline,
    config: RuleConfig | None = None,
) -> list[Finding]:
    """Run every rule and return findings ordered by severity then time."""
    config = config or RuleConfig()
    findings: list[Finding] = []
    findings.extend(detect_brute_force(events, config))
    findings.extend(detect_success_after_failures(events, config))
    findings.extend(detect_off_hours_logons(events, baseline, config))
    findings.extend(detect_new_external_source(events, baseline, config))
    findings.extend(detect_explicit_credentials(events))
    findings.extend(detect_lateral_movement(events, config))
    findings.extend(detect_service_account_interactive(events, baseline))

    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.first_seen,
            f.rule_id,
            f.entity,
        )
    )
    return findings


def highest_severity(findings: Sequence[Finding]) -> str:
    if not findings:
        return "none"
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 0))
