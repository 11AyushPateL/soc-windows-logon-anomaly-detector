"""Rendering of findings to Markdown and JSON."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from .rules import RULE_CATALOGUE, SEVERITY_ORDER, Finding, highest_severity


def severity_counts(findings: Sequence[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {name: counts.get(name, 0) for name in ("critical", "high", "medium", "low", "info")}


def plural(count: int, word: str) -> str:
    """Render '1 event' / '6 events' without ad-hoc branching at call sites."""
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def render_markdown(
    findings: Sequence[Finding],
    *,
    inputs: Sequence[str] = (),
    event_count: int = 0,
    load_stats: dict[str, int] | None = None,
    generated_at: datetime | None = None,
) -> str:
    generated_at = generated_at or datetime.now(timezone.utc)
    counts = severity_counts(findings)
    worst = highest_severity(findings)

    lines: list[str] = []
    lines.append("# Windows logon anomaly report")
    lines.append("")
    lines.append(f"- Generated (UTC): `{generated_at.isoformat(timespec='seconds')}`")
    lines.append(f"- Evidence files: {len(inputs)}")
    lines.append(f"- Logon events analysed: {event_count}")
    lines.append(f"- Findings: {len(findings)} (highest severity: **{worst}**)")
    if load_stats:
        skipped = {
            key: value
            for key, value in load_stats.items()
            if key.startswith("skipped") and value
        }
        if skipped:
            detail = ", ".join(
                f"{key.replace('skipped_', '')}={value}"
                for key, value in sorted(skipped.items())
            )
            lines.append(f"- Records skipped: {detail}")
    lines.append("")

    lines.append("## Severity summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for name in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {name} | {counts[name]} |")
    lines.append("")

    if not findings:
        lines.append("## Findings")
        lines.append("")
        lines.append("No rule fired against the supplied evidence.")
        lines.append("")
    else:
        lines.append("## Findings")
        lines.append("")
        lines.append("| ID | Severity | Entity | First seen (UTC) | Events |")
        lines.append("| --- | --- | --- | --- | --- |")
        for finding in findings:
            lines.append(
                f"| {finding.rule_id} | {finding.severity} | {finding.entity} "
                f"| {finding.first_seen.isoformat(timespec='seconds')} | {finding.event_count} |"
            )
        lines.append("")

        for index, finding in enumerate(findings, start=1):
            lines.append(f"### {index}. {finding.rule_id} - {finding.title}")
            lines.append("")
            lines.append(f"- **Severity:** {finding.severity}")
            lines.append(f"- **Entity:** `{finding.entity}`")
            lines.append(f"- **MITRE ATT&CK:** {', '.join(finding.mitre)}")
            lines.append(
                f"- **Window:** {finding.first_seen.isoformat(timespec='seconds')} "
                f"to {finding.last_seen.isoformat(timespec='seconds')} "
                f"({plural(finding.event_count, 'event')})"
            )
            lines.append("- **Evidence:**")
            for evidence in finding.evidence:
                lines.append(f"  - `{evidence}`")
            lines.append(f"- **Recommended action:** {finding.recommendation}")
            lines.append("")

    lines.append("## Detection catalogue")
    lines.append("")
    lines.append("| ID | Detection | Default severity | MITRE |")
    lines.append("| --- | --- | --- | --- |")
    for rule_id in sorted(RULE_CATALOGUE):
        meta = RULE_CATALOGUE[rule_id]
        lines.append(
            f"| {rule_id} | {meta.title} | {meta.severity} | {', '.join(meta.mitre)} |"
        )
    lines.append("")
    lines.append(
        "Findings are heuristic triage signals, not verdicts. Each one requires analyst "
        "validation against change records, asset ownership, and identity data before any "
        "action is taken against an account."
    )
    lines.append("")
    return "\n".join(lines)


def write_outputs(
    findings: Sequence[Finding],
    output_dir: str | Path,
    *,
    inputs: Sequence[str] = (),
    event_count: int = 0,
    load_stats: dict[str, int] | None = None,
    write_markdown: bool = True,
    generated_at: datetime | None = None,
) -> dict[str, Path]:
    """Write findings.json and (optionally) report.md. Returns the paths written."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    generated_at = generated_at or datetime.now(timezone.utc)
    written: dict[str, Path] = {}

    payload = {
        "tool": "soc-logon-detect",
        "generated_at": generated_at.isoformat(timespec="seconds"),
        "inputs": list(inputs),
        "event_count": event_count,
        "load_stats": load_stats or {},
        "severity_counts": severity_counts(findings),
        "highest_severity": highest_severity(findings),
        "findings": [f.to_dict() for f in findings],
    }
    json_path = output_path / "findings.json"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    written["json"] = json_path

    if write_markdown:
        markdown_path = output_path / "report.md"
        markdown_path.write_text(
            render_markdown(
                findings,
                inputs=inputs,
                event_count=event_count,
                load_stats=load_stats,
                generated_at=generated_at,
            ),
            encoding="utf-8",
        )
        written["markdown"] = markdown_path

    return written


def sort_key(finding: Finding) -> tuple:
    return (-SEVERITY_ORDER.get(finding.severity, 0), finding.first_seen, finding.rule_id)
