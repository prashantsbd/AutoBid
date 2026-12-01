"""
HostReport: collects one host's results during a run, with no dependency on
financeBot. The runner only calls these methods; rendering and the "what to
show" policy live in run_report.py (policy.md, section 5).

    report = HostReport("Ramesh Adhikari")
    report.account_checked("Sita", username)                 # counts toward "X of your Y"
    report.login_problem("Hari", username, "expired")         # invalid | expired | immature
    report.password_refreshed("Gita", username)               # forced change, restored to the same password
    report.password_reset_stuck("Kamala", username)           # forced change, left on the temporary password
    report.apply_blocked("Ram", username, "wrong_mpin")       # wrong_mpin | invalid_crn (MeroShare 409 on apply)
    report.application("Gita", username, "ABC Hydro Ltd.", "IPO", 10, 1000, "applied")
    report.add_issue("ABC Hydro Ltd.", "IPO", "Ordinary shares", "2026/11/19")

Accounts are keyed by MeroShare Username (known before login, unlike the BOID),
so calling several methods for one account is fine. Only the last 3 characters
of the username are kept (usernames vary from 4 to 8 digits), and the email
shows them as ****234.
"""

from datetime import datetime
from typing import Optional

from notifications.run_report import ACCOUNT_STATUS


class HostReport:
    def __init__(self, host_name: str, run_at: Optional[datetime] = None):
        run_at = run_at or datetime.now()
        self.host_name = host_name
        self.run_at = run_at.strftime("%d %b %Y, %I:%M %p")
        self.run_date = run_at.strftime("%d %b %Y")
        self._issues_by_name = {}
        self._accounts_by_username = {}

    def _account(self, account_name: str, username) -> dict:
        username_key = str(username).strip()
        if username_key not in self._accounts_by_username:
            # Keep only the tail: the full username is never needed for the email.
            self._accounts_by_username[username_key] = {
                "name": account_name, "username": username_key[-3:], "status": None, "notice": None, "items": [],
            }
        return self._accounts_by_username[username_key]

    def account_checked(self, account_name: str, username) -> None:
        self._account(account_name, username)

    def login_problem(self, account_name: str, username, status: str) -> None:
        """status: invalid | expired | immature (blocking, shown as Paused)."""
        if status not in ACCOUNT_STATUS:
            raise ValueError(f"unknown login status: {status!r}")
        self._account(account_name, username)["status"] = status

    def apply_blocked(self, account_name: str, username, status: str) -> None:
        """status: wrong_mpin | invalid_crn. Login worked, but MeroShare rejected the
        account's transaction PIN or CRN while applying, so the runner stopped
        submitting for it this run. Shown as Paused, like a wrong password."""
        if status not in ("wrong_mpin", "invalid_crn"):
            raise ValueError(f"unknown apply-blocked status: {status!r}")
        self._account(account_name, username)["status"] = status

    def password_refreshed(self, account_name: str, username) -> None:
        """MeroShare forced a password change and it was rotated back to the
        user's same password. The account keeps applying; the host is told and
        advised to set a new password."""
        self._account(account_name, username)["notice"] = "password_refreshed"

    def password_reset_stuck(self, account_name: str, username) -> None:
        """The forced change could not be rotated back, so the account is left on
        the temporary password. Blocking; also goes to the team alert."""
        account = self._account(account_name, username)
        account["status"] = "password_stuck"
        account["notice"] = None

    def application(self, account_name: str, username, company: str, issue_type: str,
                    units: int, amount, result: str, note: Optional[str] = None) -> None:
        """result: applied | reapplied | failed. Anything else (e.g. inProcess)
        is recorded but hidden from the email by policy."""
        item = {"company": company, "type": issue_type, "units": int(units), "amount": amount, "result": result}
        if note:
            item["note"] = note
        self._account(account_name, username)["items"].append(item)

    def add_issue(self, issue_name: str, issue_type: str, detail: str = "", closes: str = "-") -> None:
        self._issues_by_name.setdefault(
            issue_name, {"type": issue_type, "name": issue_name, "detail": detail, "closes": closes}
        )

    def stuck_accounts(self) -> list:
        """Accounts left on the temporary password (for the team alert)."""
        return [dict(account) for account in self._accounts_by_username.values() if account["status"] == "password_stuck"]

    def to_dict(self) -> dict:
        return {
            "host_name": self.host_name,
            "run_at": self.run_at,
            "run_date": self.run_date,
            "issues": list(self._issues_by_name.values()),
            "accounts": [dict(account, items=list(account["items"])) for account in self._accounts_by_username.values()],
        }
