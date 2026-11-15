"""
Run report emails, decoupled from the runner. Public API:

    from notifications import HostReport, TeamAlert, notify_host, notify_team

HostReport + notify_host: one report per host, sent after that host finishes.
TeamAlert + notify_team: one team alert per batch run, sent at the end.
See policy.md section 5 for what a host is shown.
"""

from notifications.host_report import HostReport
from notifications.notifier import notify_host, notify_team
from notifications.team_alert import TeamAlert

__all__ = ["HostReport", "TeamAlert", "notify_host", "notify_team"]
