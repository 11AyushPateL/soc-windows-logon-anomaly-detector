"""Baseline of "normal" behaviour, derived from the evidence itself.

The detector is deliberately self-contained: it builds its idea of normal from
the supplied telemetry instead of needing a separate training corpus. That keeps
it usable in a one-off investigation, and it is documented as a limitation in the
README rather than hidden.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from .parser import LogonEvent, is_machine_account, is_placeholder_ip, is_service_account


@dataclass(slots=True)
class Baseline:
    """Per-user relationships observed in the evidence, plus account classification."""

    user_hosts: dict[str, set[str]] = field(default_factory=dict)
    user_source_ips: dict[str, set[str]] = field(default_factory=dict)
    service_accounts: set[str] = field(default_factory=set)

    @classmethod
    def from_events(
        cls,
        events: Iterable[LogonEvent],
        extra_service_accounts: Sequence[str] = (),
    ) -> Baseline:
        user_hosts: dict[str, set[str]] = defaultdict(set)
        user_ips: dict[str, set[str]] = defaultdict(set)
        service_accounts = {account for account in extra_service_accounts if account}

        for event in events:
            user = event.user
            if user and (is_service_account(user) or is_machine_account(user)):
                service_accounts.add(user)
            if event.is_failure or not user:
                continue
            if event.computer:
                user_hosts[user].add(event.computer)
            if event.source_ip and not is_placeholder_ip(event.source_ip):
                user_ips[user].add(event.source_ip)

        return cls(
            user_hosts=dict(user_hosts),
            user_source_ips=dict(user_ips),
            service_accounts=service_accounts,
        )

    def known_ips(self, user: str) -> set[str]:
        return set(self.user_source_ips.get(user, set()))

    def is_service_account(self, user: str) -> bool:
        return user in self.service_accounts or is_service_account(user)
