"""Command line interface for the Windows logon anomaly detector."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from .baseline import Baseline
from .parser import is_service_account, load_events
from .report import plural, severity_counts, write_outputs
from .rules import SEVERITY_ORDER, RuleConfig, highest_severity, run_all

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "none")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-logon-detect",
        description=(
            "Detect suspicious Windows logon behaviour (brute force, credential "
            "compromise, lateral movement) in exported Security event telemetry."
        ),
        epilog=(
            "Exit codes: 0 = no finding at or above --fail-on, 1 = threshold met, "
            "2 = input or parsing error."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        help="JSON/CSV files or directories containing exported logon events.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="out",
        help="Directory for findings.json and report.md (default: out).",
    )
    parser.add_argument(
        "--brute-threshold",
        type=int,
        default=5,
        help="Failures required to raise SEC-001/SEC-002 (default: 5).",
    )
    parser.add_argument(
        "--brute-window",
        type=int,
        default=10,
        help="Sliding window in minutes for SEC-001 (default: 10).",
    )
    parser.add_argument(
        "--success-window",
        type=int,
        default=15,
        help="Minutes after a failure burst in which a success raises SEC-002 (default: 15).",
    )
    parser.add_argument(
        "--business-hours",
        default="7-21",
        metavar="START-END",
        help="UTC hours treated as normal for SEC-003, e.g. 7-21 (default: 7-21).",
    )
    parser.add_argument(
        "--lateral-hosts",
        type=int,
        default=3,
        help="Distinct hosts required for SEC-006 (default: 3).",
    )
    parser.add_argument(
        "--lateral-window",
        type=int,
        default=24,
        help="Rolling window in hours for SEC-006 (default: 24).",
    )
    parser.add_argument(
        "--service-account",
        action="append",
        default=[],
        metavar="NAME",
        help="Treat NAME as a service account (repeatable). Names matching svc_/srv_/sa_ "
        "and machine accounts ending in $ are detected automatically.",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="Exit non-zero when a finding at or above this severity exists (default: high).",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Write findings.json only, skipping the Markdown report.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress the console summary.",
    )
    return parser


def _parse_business_hours(value: str) -> tuple[int, int]:
    try:
        start_text, end_text = value.split("-", 1)
        start, end = int(start_text), int(end_text)
    except (ValueError, AttributeError):
        raise SystemExit(
            f"error: --business-hours must look like 7-21, got {value!r}"
        ) from None
    if not (0 <= start < 24 and 0 <= end <= 24) or start >= end:
        raise SystemExit("error: --business-hours must satisfy 0 <= start < end <= 24")
    return start, end


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    start_hour, end_hour = _parse_business_hours(args.business_hours)

    if args.brute_threshold < 1:
        print("error: --brute-threshold must be >= 1", file=sys.stderr)
        return 2

    config = RuleConfig(
        brute_threshold=args.brute_threshold,
        brute_window_minutes=args.brute_window,
        success_after_failures_minutes=args.success_window,
        business_hours_start=start_hour,
        business_hours_end=end_hour,
        lateral_min_hosts=args.lateral_hosts,
        lateral_window_hours=args.lateral_window,
    )

    try:
        events, stats = load_events(args.inputs)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not events:
        print(
            "error: no supported logon events (4624/4625/4634/4648/4672) were loaded",
            file=sys.stderr,
        )
        return 2

    extra_service_accounts = list(args.service_account)
    for user in {event.user for event in events}:
        if is_service_account(user):
            extra_service_accounts.append(user)

    baseline = Baseline.from_events(events, extra_service_accounts)
    findings = run_all(events, baseline, config)

    written = write_outputs(
        findings,
        args.output,
        inputs=[str(Path(p)) for p in args.inputs],
        event_count=len(events),
        load_stats=stats,
        write_markdown=not args.json_only,
    )

    if not args.quiet:
        counts = severity_counts(findings)
        worst = highest_severity(findings)
        print(f"events analysed : {len(events)}")
        print(f"service accounts: {len(baseline.service_accounts)}")
        if findings:
            summary = ", ".join(f"{name}={count}" for name, count in counts.items() if count)
        else:
            summary = "none"
        print(f"findings        : {summary}")
        print(f"highest severity: {worst}")
        for finding in findings:
            print(
                f"  [{finding.severity.upper():8}] {finding.rule_id} {finding.entity} "
                f"({plural(finding.event_count, 'event')})"
            )
        for kind, path in written.items():
            print(f"{kind:8} written : {path}")

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
