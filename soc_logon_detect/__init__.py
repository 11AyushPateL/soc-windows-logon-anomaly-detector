"""Windows logon anomaly detector for SOC triage.

Parses exported Windows Security logon telemetry, builds a behavioural baseline,
and applies seven documented detections with MITRE ATT&CK mapping.
"""

from __future__ import annotations

__version__ = "1.0.0"

from .baseline import Baseline
from .parser import LogonEvent, load_events, parse_timestamp
from .report import render_markdown, write_outputs
from .rules import RULE_CATALOGUE, Finding, RuleConfig, run_all

__all__ = [
    "Baseline",
    "Finding",
    "LogonEvent",
    "RULE_CATALOGUE",
    "RuleConfig",
    "load_events",
    "parse_timestamp",
    "render_markdown",
    "run_all",
    "write_outputs",
    "__version__",
]
