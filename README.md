# soc-logon-detect

SOC triage tool for Windows logon telemetry. Point it at exported Security event
logs (JSON or CSV) and it returns ranked findings for brute force, credential
compromise, lateral movement, and service-account misuse — each mapped to MITRE
ATT&CK, with an evidence trail and a recommended analyst action.

Pure Python standard library. No dependencies, no network calls, no agent, and no
data leaves the host — which is what you want when the evidence is a client's
Security log.

```
$ python -m soc_logon_detect sample_data/logons.json -o out
events analysed : 31
service accounts: 2
findings        : critical=1, high=6, medium=2
highest severity: critical
  [CRITICAL] SEC-002 j.smith (7 events)
  [HIGH    ] SEC-007 svc_backup on SRV-FS01 (1 event)
  [HIGH    ] SEC-001 administrator <- 198.51.100.23 (7 events)
  [HIGH    ] SEC-006 s.iyer (3 events)
  [HIGH    ] SEC-005 a.patel -> WKS-014 (runas.exe) (1 event)
  [HIGH    ] SEC-004 k.desai <- 198.51.100.7 (1 event)
  [HIGH    ] SEC-001 j.smith <- 203.0.113.44 (6 events)
  [MEDIUM  ] SEC-005 d.mehta -> WKS-014 (chrome.exe) (1 event)
  [MEDIUM  ] SEC-003 m.rao on WKS-019 (1 event)
json     written : out\findings.json
markdown written : out\report.md
```

## Why this exists

A Windows Security log answers "what happened" only after someone asks it the
right questions. During triage the expensive step is not reading events, it is
noticing a *pattern* — six failures then a success, one account touching three
servers in half an hour — buried in tens of thousands of routine logons.

This tool encodes seven of those patterns as explicit, tunable, testable rules.
Every finding states why it fired, which events support it, and what the analyst
should do next. It deliberately does **not** declare anything malicious: it
produces triage leads with evidence, and the analyst decides.

## Detections

| ID | Detection | Default severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| SEC-001 | Password brute force burst (repeated 4625 per account + source) | high | T1110.001, T1110.003 |
| SEC-002 | Successful logon immediately after a failure burst | critical | T1110.001, T1078 |
| SEC-003 | Interactive logon by a named account outside business hours | medium | T1078 |
| SEC-004 | Internal-only account seen for the first time from a public IP | high | T1078, T1133 |
| SEC-005 | Explicit credential use (4648) | high / medium | T1078, T1021.001, T1059.001 |
| SEC-006 | Network logons to multiple distinct hosts (lateral movement) | high | T1021.002, T1570 |
| SEC-007 | Service or machine account used interactively | high | T1078.002, T1078.001 |

Full detection logic, tuning guidance, and known limitations:
[docs/detection-catalogue.md](docs/detection-catalogue.md).

## Install

Python 3.10+. Nothing to install for CLI use:

```bash
git clone https://github.com/11AyushPateL/soc-windows-logon-anomaly-detector.git
cd soc-windows-logon-anomaly-detector
python -m pytest              # 41 tests, no dependencies
python -m soc_logon_detect sample_data/logons.json -o out
```

Optional editable install, which also puts `soc-logon-detect` on PATH:

```bash
pip install -e ".[dev]"
soc-logon-detect sample_data/logons.json -o out
```

## Collecting input

The parser accepts JSON or CSV with flexible column names, so an export is
enough — no pre-processing script. Recognised events: 4624, 4625, 4634, 4648,
4672. Anything else in the file is counted and skipped.

**JSON export** (one object per event, or `{"events": [...]}`):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4648} -MaxEvents 5000 |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    [pscustomobject]@{
      EventID     = $_.Id
      TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
      TargetUserName = $x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName' | ForEach-Object '#text'
      Computer    = $_.MachineName
      LogonType   = $x.Event.EventData.Data | Where-Object Name -eq 'LogonType'   | ForEach-Object '#text'
      IpAddress   = $x.Event.EventData.Data | Where-Object Name -eq 'IpAddress'   | ForEach-Object '#text'
      ProcessName = $x.Event.EventData.Data | Where-Object Name -eq 'ProcessName' | ForEach-Object '#text'
    }
  } | ConvertTo-Json -Depth 3 | Set-Content logons.json
```

**CSV export**: `wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:csv /c:5000 > logons.csv`

Column names are normalised, so `EventID`, `event_id`, `TimeCreated`,
`TargetUserName`, `IpAddress`, `ProcessName`, `LogonType` and their common
variants all resolve. Unknown columns are ignored. Timestamps may be ISO 8601
with offsets, `Z`, 7-digit fractional seconds, or `YYYY-MM-DD HH:MM:SS`.

## Usage

```bash
python -m soc_logon_detect <files-or-dirs> [options]
```

| Option | Default | Effect |
| --- | --- | --- |
| `-o, --output DIR` | `out` | Directory for `findings.json` and `report.md` |
| `--brute-threshold N` | `5` | Failures needed for SEC-001 / SEC-002 |
| `--brute-window MIN` | `10` | Sliding window for SEC-001 |
| `--success-window MIN` | `15` | Look-back for SEC-002 |
| `--business-hours A-B` | `7-21` | Normal UTC hours for SEC-003 |
| `--lateral-hosts N` | `3` | Distinct hosts for SEC-006 |
| `--lateral-window H` | `24` | Rolling window for SEC-006 |
| `--service-account NAME` | — | Declare a service account (repeatable) |
| `--fail-on LEVEL` | `high` | Exit 1 at or above this severity |
| `--json-only` | off | Skip the Markdown report |
| `--quiet` | off | Suppress console summary |

Directories are scanned recursively for `.json`/`.csv`. Duplicate events across
merged exports are collapsed, and the counts of skipped/duplicate records are
reported in the output so nothing disappears silently.

**Exit codes** make it usable in pipelines: `0` = nothing at or above
`--fail-on`, `1` = threshold met, `2` = input or parsing error.

## Output

`findings.json` — machine-readable, for a SIEM forwarder, ticketing, or further
enrichment:

```json
{
  "tool": "soc-logon-detect",
  "event_count": 31,
  "highest_severity": "critical",
  "severity_counts": { "critical": 1, "high": 6, "medium": 2, "low": 0, "info": 0 },
  "findings": [
    {
      "rule_id": "SEC-002",
      "severity": "critical",
      "entity": "j.smith",
      "mitre": ["T1110.001", "T1078"],
      "first_seen": "2026-12-14T23:41:02+00:00",
      "duration_seconds": 68,
      "event_count": 7,
      "evidence": ["2026-12-14T23:41:02+00:00 4625 j.smith on WKS-031 type 3 from 203.0.113.44"]
    }
  ]
}
```

`report.md` — analyst-facing: severity summary, findings table, per-finding
evidence and recommended action, plus the detection catalogue as an appendix.

## Design notes

- **Rules are pure functions.** `detect_*(events, config)` takes data and returns
  findings — no clock reads, no globals, no IO. That is why every rule has a
  deterministic unit test, including the negative cases that matter for a
  detection tool (below threshold, outside window, service account excluded).
- **The baseline is built from the evidence, not a training corpus.** Practical
  for one-off investigations, and it is stated as a limitation rather than
  hidden. For production use, seed `Baseline` from a known-good 30-day window.
- **Severity is triage priority, not a verdict.** SEC-004 and SEC-007 are
  policy-and-context rules; they need asset ownership data to be conclusive.
- **Address classification is explicit.** `ipaddress.is_private` reports
  documentation and IETF-reserved ranges as private, which would silently disable
  external-source detection on test data. `_INTERNAL_NETWORKS` lists the ranges
  that count as internal, so behaviour is predictable and reviewable.

## Status and limitations

Validated against the 31-event synthetic scenario in `sample_data/` (see
`tests/test_rules.py::test_sample_data_produces_expected_findings`) and 41 unit
tests. **Not yet validated against a production Security log** — worth stating
plainly. Expect tuning on real data, particularly:

- SEC-003 will be noisy for organisations with genuine night shifts; raise
  `--business-hours` or use `off_hours_min_events` in `RuleConfig`.
- SEC-004 skips accounts whose only observed source addresses are public (remote
  workers, VPN egress), because "first seen" carries no signal there.
- Times are compared in UTC. Convert local-time exports before analysis, or
  findings will shift by the host's offset.
- Event correlation stops at logon events. Correlating with 4688 process
  creation is the natural next step and is where the strongest evidence lives.

## Roadmap

- [ ] Ingest `.evtx` directly (optional `python-evtx` extra)
- [ ] Correlate 4688 process creation for post-logon activity in SEC-002/SEC-006
- [ ] Per-account baselines persisted between runs, so "first seen" survives
      across investigations
- [ ] Sigma rule export, so these detections can be deployed in a SIEM
- [ ] HTML report with a timeline view

## License

MIT — see [LICENSE](LICENSE).
