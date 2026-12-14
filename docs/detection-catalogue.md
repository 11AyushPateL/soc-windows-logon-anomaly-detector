# Detection catalogue

Reference for the seven detections in `soc_logon_detect`. Each entry states what
the rule observes, why that matters operationally, the false positives to expect,
and how to tune it.

All times are UTC. Findings are triage leads, not verdicts.

---

## SEC-001 — Password brute force burst

- **Severity:** high
- **Events:** 4625
- **ATT&CK:** T1110.001 (Password Guessing), T1110.003 (Password Spraying)
- **Data:** failures grouped by `(account, source address)`, sliding window
- **Default:** 5 failures in 10 minutes (`--brute-threshold`, `--brute-window`)

Pattern of online password guessing against one account from one source. Grouping
by source separates a single attacker from unrelated users mistyping passwords on
a shared terminal.

**False positives:** a user with a stale saved credential, a misconfigured
service retrying, RDP clients with cached passwords after a forced password
change.

**Tuning:** if the estate has many short-lived service accounts, raise the
threshold rather than narrowing the window — narrowing misses slow, low-rate
guessing.

**Escalation:** correlated with SEC-002, treat as credential compromise.

---

## SEC-002 — Successful logon immediately after a failure burst

- **Severity:** critical
- **Events:** 4625 → 4624
- **ATT&CK:** T1110.001, T1078 (Valid Accounts)
- **Data:** per account, success preceded by ≥ threshold failures within the
  look-back window
- **Default:** 5 failures within 15 minutes before the success
  (`--success-window`)

The single strongest automated indicator that a guessed or sprayed password was
accepted. High severity is intentional: the cost of a false positive is an
analyst hour, the cost of a miss is an initial-access foothold.

**False positives:** a user who mistypes a password repeatedly and then gets it
right, or a password change mid-session. Distinguish by source address: the
attacker's source differs from the user's normal one, and the user is usually
already authenticated elsewhere.

**Analyst action:** preserve the logon events before remediation, reset the
credential, revoke sessions and refresh tokens, then review what the account
touched from that source.

**Tuning:** the look-back is deliberately short. Widening it past an hour dilutes
the signal into "user had a bad morning".

---

## SEC-003 — Interactive logon outside business hours

- **Severity:** medium
- **Events:** 4624 with logon type 2, 10, 11, 12
- **ATT&CK:** T1078
- **Data:** named accounts only; service and machine accounts excluded
- **Default:** outside 07:00–21:00 UTC (`--business-hours`)

Off-hours human activity is a weak but useful lead, especially for accounts that
never normally work nights. It is medium because it is context-dependent by
nature.

**False positives:** on-call staff, timezone distribution, overtime during an
incident, and above all **UTC conversion** — a local-time export will shift every
finding by the host's offset. Verify the export timezone before believing a
result.

**Tuning:** set `--business-hours` to the estate's actual core hours. For
follow-the-sun organisations, this rule is close to worthless and should be
disabled by narrowing the window to nothing rather than left noisy.

**Coupling:** RDP (type 10) outside hours from an unusual source is far more
interesting than a console logon. Correlate with SEC-004.

---

## SEC-004 — Internal-only account seen from a public IP

- **Severity:** high
- **Events:** 4624, logon type 3
- **ATT&CK:** T1078, T1133 (External Remote Services)
- **Data:** accounts with a private-address footprint, network logon from a
  public address not previously observed for that account

Narrow on purpose. An account that normally authenticates only from RFC1918
space does not suddenly appear from a routable address for benign reasons.

**Excluded by design:** accounts whose only observed sources are public (remote
workers, VPN egress, cloud jump hosts), because "first seen" carries no signal
there. This is a real blind spot: a compromised remote worker's account will not
trip this rule.

**False positives:** VPN concentrators that present a public source IP, mobile
hotspot use by an executive, newly deployed cloud infrastructure.

**Tuning:** maintain a list of legitimate VPN egress ranges and suppress them.
That list belongs in configuration, not in the rule.

**Address classification:** `_INTERNAL_NETWORKS` in `parser.py` defines the
internal ranges (RFC1918, loopback, CGNAT, link-local, IPv6 ULA/link-local).
Documentation ranges are treated as external so sample data behaves like
production. `ipaddress.is_private` is not used directly — it classifies
documentation ranges as private, which would silently disable this rule.

---

## SEC-005 — Explicit credential use (4648)

- **Severity:** high for movement tooling, medium otherwise
- **Events:** 4648
- **ATT&CK:** T1078, T1021.001 (RDP), T1059.001 (PowerShell)
- **Data:** every 4648, escalated when the launching process is on
  `SENSITIVE_LAUNCHERS` (`runas.exe`, `mstsc.exe`, `psexec.exe`, `wmic.exe`,
  `winrs.exe`, `powershell.exe`, `pwsh.exe`, `schtasks.exe`)

4648 means someone supplied credentials to start a new logon — `runas`, an RDP
connect, a remote service creation. It is how lateral movement with recovered
credentials looks, and also how half the administrative toolkit works.

**False positives:** routine admin work; this rule will be noisy in an
environment with many administrators. That is why it is high/medium rather than
critical.

**Analyst action:** identify operator and change ticket; correlate parent
process, command line, and destination host. A workstation generating 4648 toward
many servers is a classic propagation pattern.

**Tuning:** extend `SENSITIVE_LAUNCHERS` with in-house movement tooling. Consider
whitelisting known admin jump hosts — and log that decision.

---

## SEC-006 — Network logons to multiple distinct hosts

- **Severity:** high
- **Events:** 4624, logon type 3
- **ATT&CK:** T1021.002 (SMB/Windows Admin Shares), T1570 (Lateral Tool Transfer)
- **Data:** distinct target computers per account inside a rolling window
- **Default:** 3 hosts in 24 hours (`--lateral-hosts`, `--lateral-window`)

Distinct hosts, not logon count — repeated logons to one file server are normal,
fan-out to three servers in half an hour is not.

**False positives:** login scripts, inventory agents, backup software, and any
account whose job is genuinely to touch many hosts. Check the account's role
before escalating.

**Tuning:** the default of 3 is aggressive for server-farm administration.
Exclude known orchestration accounts with `--service-account`.

**Escalation:** pair with SEC-005 on the same account; together they describe
movement with explicit credentials.

---

## SEC-007 — Service or machine account used interactively

- **Severity:** high
- **Events:** 4624 with logon type 2, 10, 11, 12
- **ATT&CK:** T1078.002 (Domain Accounts), T1078.001 (Default Accounts)
- **Data:** accounts matching `^(svc|srv|sa|service|app|sql)[-_.]?` or ending in
  `$`, plus anything passed with `--service-account`
- **Default:** enabled

Service accounts run services; a human session on one is either credential misuse
or a misconfigured service. Machine accounts are included because a machine
account with an interactive session is a strong signal of token theft or a
pass-the-hash style technique.

**False positives:** automated tools that legitimately create interactive
sessions (GUI test runners, some backup consoles), and names that match the
pattern without being service accounts. Use `--service-account` to declare real
service accounts and rename anything that collides.

**Analyst action:** confirm whether a human used it; if so rotate the credential,
restrict logon rights to "Log on as a service", and review the session's activity.

---

## Behaviour common to all rules

- **One finding per entity.** A rule reports an account/source pair once, with
  the full event count and time span, rather than one finding per event.
- **Evidence is capped at six lines** per finding to keep reports readable; the
  counts and timestamps in the finding describe the full set. Raw events remain
  in the source export.
- **Events are de-duplicated** across inputs before analysis, so re-exported
  overlapping ranges do not inflate counts.
- **Unsupported events are counted, not silently dropped** — `skipped_unsupported`
  appears in the report header.

## Not covered, and known gaps

| Gap | Why it matters | Next step |
| --- | --- | --- |
| Process creation (4688) not correlated | Post-logon activity is where the strongest evidence sits | Roadmap item |
| No `.evtx` parsing | Requires an export step first | Roadmap item |
| No persistence across runs | "First seen" resets per investigation | Roadmap item |
| No Kerberos (4768/4769) coverage | Kerberoasting and ticket abuse invisible | Separate rule set |
| No lockout/disable events (4740/4725) | Account state changes not tracked | Add to parser |
| UTC assumed | Local-time exports shift findings | Documented in README |
