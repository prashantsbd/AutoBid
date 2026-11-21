"""
The only calls the runner needs. Both apply policy.md section 5 and never
raise, so a mail problem can't stop the batch.

    notify_host(host_email, report)  -> per-host run report, after each host
    notify_team(team_alert)          -> ONE alert to MAIL_OWNER_EMAIL at the end of
                                        the run, listing every account left on the
                                        temporary password, grouped by host

Each returns a short outcome string the runner can log as-is:
    "sent" | "skipped:disabled" | "skipped:no_recipient" |
    "skipped:no_attention" | "skipped:duplicate" | "failed"
"""

import os
import re
from html import escape

from notifications.host_report import HostReport
from notifications.mailer import mail_enabled, send_mail
from notifications.run_report import BRAND, has_attention, render_html, render_text, subject
from notifications.team_alert import TeamAlert

# Exactly one plain address. Sheet values like "x,evil@a.com" or '"a"<evil@a.com>'
# would otherwise be parsed by the email library as extra recipients.
_EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")

# One mail per (kind, recipient, run key): guards against a retry loop mailing twice.
_sent_keys = set()


def _valid_recipient(address: str) -> str:
    address = (address or "").strip()
    return address if _EMAIL_PATTERN.match(address) else ""


def _deliver_once(sent_key: tuple, recipient: str, mail_subject: str, html: str, text: str) -> str:
    if sent_key in _sent_keys:
        return "skipped:duplicate"
    delivered = send_mail(recipient, mail_subject, html, text)
    if delivered:
        _sent_keys.add(sent_key)
    return "sent" if delivered else "failed"


def notify_host(host_email: str, report: HostReport) -> str:
    try:
        if not mail_enabled():
            return "skipped:disabled"
        recipient = _valid_recipient(host_email)
        if not recipient:
            return "skipped:no_recipient"

        report_data = report.to_dict()
        if not has_attention(report_data):
            return "skipped:no_attention"

        sent_key = ("host", recipient.lower(), report.host_name, report.run_at)
        return _deliver_once(sent_key, recipient, subject(report_data),
                             render_html(report_data), render_text(report_data))
    except Exception as error:
        print(f"[mail] notify_host error: {type(error).__name__}")
        return "failed"


def _contact_text(host_entry: dict) -> str:
    contacts = [contact for contact in (host_entry["host_email"], host_entry["host_phone"]) if contact]
    return " · ".join(contacts) if contacts else "no contact on record"


def _team_text(alert_data: dict, account_count: int) -> str:
    lines = [
        f"{BRAND} - team alert",
        f"Run: {alert_data['run_at']} (GMT +5:45)",
        "",
        f"MeroShare forced a password change and the runner could not switch {account_count} "
        f"account{'s' if account_count != 1 else ''} back to the user's password. "
        "They are on the temporary password and paused.",
    ]
    for host_entry in alert_data["hosts"]:
        lines += ["", f"{host_entry['host_name']} ({_contact_text(host_entry)})"]
        lines += [f"  - {account['name']} (Username ****{account['username']})" for account in host_entry["accounts"]]
    lines += [
        "",
        "Follow up: each user must reset their MeroShare password and update it in the app. "
        "Rotate TEMP_PASSWORD if it may have been exposed.",
    ]
    return "\n".join(lines)


def _team_html(alert_data: dict, account_count: int) -> str:
    host_blocks = "".join(
        '<div style="margin:14px 0 0 0;padding:12px 14px;border:1px solid #E3E8EE;border-radius:8px;">'
        f'<div style="font-weight:bold;">{escape(host_entry["host_name"])}</div>'
        f'<div style="font-size:12px;color:#5A6B7D;">{escape(_contact_text(host_entry))}</div>'
        '<ul style="margin:6px 0 0 0;padding-left:18px;">'
        + "".join(f"<li>{escape(account['name'])} (Username ****{escape(account['username'])})</li>"
                  for account in host_entry["accounts"])
        + "</ul></div>"
        for host_entry in alert_data["hosts"]
    )
    return (
        '<!DOCTYPE html><html><body style="margin:0;padding:24px 12px;background:#F3F5F8;">'
        '<div style="max-width:600px;margin:0 auto;background:#FFFFFF;border:1px solid #E3E8EE;border-radius:12px;'
        'padding:24px;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:21px;color:#0F2233;">'
        '<div style="font-weight:bold;color:#B42318;">Team alert · accounts on temporary password</div>'
        f'<p style="margin:8px 0 0 0;color:#4A5A6B;">Run {escape(alert_data["run_at"])} (GMT +5:45) · '
        f'{account_count} account{"s" if account_count != 1 else ""} across {len(alert_data["hosts"])} '
        f'host{"s" if len(alert_data["hosts"]) != 1 else ""}</p>'
        '<p style="margin:12px 0 0 0;">MeroShare forced a password change and the runner could not switch these '
        "accounts back to the user's password. They are on the temporary password and paused.</p>"
        f"{host_blocks}"
        '<p style="margin:16px 0 0 0;color:#4A5A6B;">Follow up: each user must reset their MeroShare password and '
        "update it in the app. Rotate TEMP_PASSWORD if it may have been exposed.</p>"
        "</div></body></html>"
    )


def notify_team(team_alert: TeamAlert) -> str:
    """Call once at the end of the run. Never includes any password."""
    try:
        if not mail_enabled():
            return "skipped:disabled"
        recipient = _valid_recipient(os.getenv("MAIL_OWNER_EMAIL"))
        if not recipient:
            return "skipped:no_recipient"
        if not team_alert.has_alerts():
            return "skipped:no_attention"

        alert_data = team_alert.to_dict()
        account_count = team_alert.account_count()
        mail_subject = (f"Action needed · {account_count} account{'s' if account_count != 1 else ''} "
                        f"on temporary password · run {alert_data['run_at']}")
        sent_key = ("team", recipient.lower(), alert_data["run_at"])
        return _deliver_once(sent_key, recipient, mail_subject,
                             _team_html(alert_data, account_count), _team_text(alert_data, account_count))
    except Exception as error:
        print(f"[mail] notify_team error: {type(error).__name__}")
        return "failed"
