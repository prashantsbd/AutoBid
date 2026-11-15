"""
Simulate a batch with fake data, through the same API the runner uses.

    python -m notifications.preview                   # writes notifications/preview.html (first host)
    python -m notifications.preview --send you@x.com  # also emails every host report and the one
                                                      # team alert to that address (uses .env SMTP_*)
"""

import argparse
from pathlib import Path

from dotenv import load_dotenv

from notifications import HostReport, TeamAlert, notify_host, notify_team
from notifications.run_report import render_html

# (host_id, host_email, host_phone) as they would come from ActHosts; fake values.
SAMPLE_HOSTS = {
    "Anjali Shrestha": (1, "anjali.sample@example.com", "9800000001"),
    "Bishal Karki": (2, "bishal.sample@example.com", "9800000002"),
    "Nirmala Joshi": (3, "nirmala.sample@example.com", ""),
}


def sample_reports() -> list:
    first_host = HostReport("Anjali Shrestha")
    first_host.add_issue("Sample Upper Hydro Ltd.", "IPO", "Ordinary shares · min 10 units @ NPR 100", "2026/11/20")
    first_host.add_issue("Trial Microfinance Ltd.", "Right share", "Reserved · NPR 100 per unit", "2026/11/27")
    first_host.application("Anjali Shrestha", "1301000000006021", "Sample Upper Hydro Ltd.", "IPO", 10, 1000, "applied")
    first_host.password_refreshed("Rohan Shrestha", "1301000000001184")
    first_host.application("Rohan Shrestha", "1301000000001184", "Sample Upper Hydro Ltd.", "IPO", 10, 1000, "applied")
    first_host.application("Rohan Shrestha", "1301000000001184", "Trial Microfinance Ltd.", "Right share", 30, 3000, "reapplied")
    first_host.password_reset_stuck("Kiran Maharjan", "1301000000009352")
    first_host.login_problem("Sunita Maharjan", "1301000000004476", "expired")
    first_host.application("Pooja Rai", "1301000000002690", "Sample Upper Hydro Ltd.", "IPO", 10, 1000, "failed",
                           note="Submission error")
    # hidden from the email: nothing applicable / still in process from an earlier batch
    first_host.account_checked("Dinesh Rai", "1301000000007713")
    first_host.application("Asha Gurung", "1301000000005538", "Older Hydro Ltd.", "IPO", 10, 1000, "inProcess")

    second_host = HostReport("Bishal Karki")
    second_host.add_issue("Sample Upper Hydro Ltd.", "IPO", "Ordinary shares · min 10 units @ NPR 100", "2026/11/20")
    second_host.password_reset_stuck("Bishal Karki", "1301000000003317")
    second_host.password_reset_stuck("Sarita Karki", "1301000000008064")
    second_host.application("Aayush Karki", "1301000000005129", "Sample Upper Hydro Ltd.", "IPO", 10, 1000, "applied")

    # no stuck accounts: contributes nothing to the team alert
    third_host = HostReport("Nirmala Joshi")
    third_host.add_issue("Sample Upper Hydro Ltd.", "IPO", "Ordinary shares · min 10 units @ NPR 100", "2026/11/20")
    third_host.application("Nirmala Joshi", "1301000000006650", "Sample Upper Hydro Ltd.", "IPO", 10, 1000, "applied")

    return [first_host, second_host, third_host]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--send", metavar="EMAIL")
    args = parser.parse_args()
    if args.send:
        load_dotenv()

    host_reports = sample_reports()
    html = render_html(host_reports[0].to_dict())
    preview_path = Path(__file__).with_name("preview.html")
    preview_path.write_text(html, encoding="utf-8")
    print(f"wrote {preview_path} ({len(html.encode()) // 1024} KB)")

    team_alert = TeamAlert()
    for report in host_reports:
        host_id, host_email, host_phone = SAMPLE_HOSTS[report.host_name]
        if args.send:
            print(f"host report ({report.host_name}):", notify_host(args.send, report, force=True))
        team_alert.add_host_report(report, host_id=host_id, host_email=host_email, host_phone=host_phone)

    print(f"team alert collected {team_alert.account_count()} account(s) from {len(team_alert.to_dict()['hosts'])} host(s)")
    if args.send:
        print("team alert:", notify_team(team_alert, team_email=args.send, force=True))
