"""
TeamAlert: collects, across the whole batch, the accounts left on the temporary
password (forced password change that could not be rotated back), grouped by
ActHost. The runner adds each host's report as it finishes, then sends ONE team
email at the end of the run with notify_team(team_alert), instead of one per host.

    team_alert = TeamAlert()
    for host in hosts:
        report = HostReport(host.name)
        ...                                            # process accounts
        notify_host(host.email, report)
        team_alert.add_host_report(report, host_id=host.id, host_email=host.email, host_phone=host.phone)
    notify_team(team_alert)                             # once, after all hosts

No passwords are ever stored here; only names, the last 3 characters of the username and the
host's contact details so the team can follow up.
"""

from datetime import datetime
from typing import Optional

from notifications.host_report import HostReport


class TeamAlert:
    def __init__(self, run_at: Optional[datetime] = None):
        run_at = run_at or datetime.now()
        self.run_at = run_at.strftime("%d %b %Y, %I:%M %p")
        self._hosts_by_key = {}

    def add_host_report(self, report: HostReport, host_id=None,
                        host_email: str = "", host_phone: str = "") -> None:
        """Keep only this host's stuck accounts. Hosts with none are not stored."""
        stuck_accounts = [
            {"name": account["name"], "username": account["username"]} for account in report.stuck_accounts()
        ]
        if not stuck_accounts:
            return
        host_key = str(host_id) if host_id is not None else report.host_name
        host_entry = self._hosts_by_key.setdefault(host_key, {
            "host_id": host_id,
            "host_name": report.host_name,
            "host_email": host_email or "",
            "host_phone": host_phone or "",
            "accounts": [],
        })
        known_usernames = {account["username"] for account in host_entry["accounts"]}
        host_entry["accounts"] += [account for account in stuck_accounts if account["username"] not in known_usernames]

    def has_alerts(self) -> bool:
        return bool(self._hosts_by_key)

    def account_count(self) -> int:
        return sum(len(host_entry["accounts"]) for host_entry in self._hosts_by_key.values())

    def to_dict(self) -> dict:
        return {
            "run_at": self.run_at,
            "hosts": [dict(host_entry, accounts=list(host_entry["accounts"]))
                      for host_entry in self._hosts_by_key.values()],
        }
