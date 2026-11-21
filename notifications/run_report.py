"""
Per-host run report email (HTML + plain text).

Layout is from the Claude Design "IPO Run Report Email": table-based, inline
styles, fluid 600px card (max-width + MSO ghost table) so it stays readable
on phones even when a client strips the <style> block.

No external images or fonts on purpose: they get blocked and hurt spam scores.
Only the last 3 characters of the MeroShare username are ever rendered (****234).
"""

from html import escape

BRAND = "IPO Auto-Apply"
FONT = "Inter,Arial,Helvetica,sans-serif"

# Blocking account status (the account could not apply this run; counts as Paused).
# status -> (pill label, pill background, pill text colour, explanation)
ACCOUNT_STATUS = {
    "invalid": ("Wrong password", "#FDE8E8", "#B42318",
                "MeroShare password changed or incorrect. Applications resume once it’s updated."),
    "expired": ("Expired", "#FDEBDD", "#A8430F",
                "Account has expired. Skipped for this batch."),
    "immature": ("Immature", "#F1F7DC", "#4D6B0F",
                 "Account isn’t eligible to apply yet. No action needed."),
    "password_stuck": ("Reset needed", "#FDE8E8", "#B42318",
                       "MeroShare forced a password change and we couldn’t switch it back to yours. "
                       "Reset your MeroShare password, then update it in the app. Our team has been notified."),
    "run_error": ("Not checked", "#EEF2F6", "#33424F",
                  "We couldn’t check this account today due to a technical issue. It’ll be retried next run."),
}

# Non-blocking notice (the account still applied), shown as a light-orange
# recommendation box. notice -> (title, short message)
ACCOUNT_NOTICE = {
    "password_refreshed": ("Password refreshed",
                           "MeroShare forced a change; we kept your same password. "
                           "Recommended: set a new one and update it in the app."),
}
NOTICE_BACKGROUND = "#FFF4E5"
NOTICE_BORDER = "#FAD7A5"
NOTICE_TEXT_COLOR = "#8A4B08"

# Application result -> (pill label, pill background, pill text colour)
RESULT = {
    "applied": ("Applied", "#E3F6EC", "#0B6B3A"),
    "reapplied": ("Reapplied", "#FDF3DA", "#8A5A00"),
    "failed": ("Failed", "#FDE8E8", "#B42318"),
}

# Default short note per result. "reapplied" only happens after the clearing house
# couldn't lock the amount, so that's the one thing we actually know at that point.
RESULT_NOTE = {
    "reapplied": "Last attempt: insufficient balance",
}

ISSUE_TYPE = {
    "IPO": ("#E3EEF8", "#00477D"),
    "Right share": ("#E0F4F2", "#0B5F5B"),
}

# Statuses that mean the host has to change their password.
PASSWORD_ACTION_STATUSES = {"invalid", "password_stuck"}


def _mask_username(username) -> str:
    # Fixed 4 stars regardless of length, so the mask doesn't reveal how long the username is.
    return "****" + str(username or "")[-3:]


def _initials(name: str) -> str:
    name_parts = name.split()
    return ((name_parts[0][:1] + name_parts[-1][:1]) if name_parts else "?").upper()


def _npr(amount) -> str:
    return f"NPR {int(amount):,}"


def _plural(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


def attention_accounts(report: dict) -> list:
    """Accounts the host has to see: a login problem, a password notice, or an
    application that was applied / reapplied / failed in this run. Accounts with
    nothing applicable, or whose application is still in process from an earlier
    batch, are left out (see policy.md, "Run report emails")."""
    shown_accounts = []
    for account in report["accounts"]:
        shown_items = [item for item in account.get("items", []) if item.get("result") in RESULT]
        if account.get("status") in ACCOUNT_STATUS or account.get("notice") in ACCOUNT_NOTICE or shown_items:
            shown_accounts.append({**account, "items": shown_items})
    return shown_accounts


def summarize(report: dict) -> dict:
    shown_accounts = attention_accounts(report)
    shown_items = [item for account in shown_accounts for item in account["items"]]
    return {
        "applied": sum(item["result"] == "applied" for item in shown_items),
        "reapplied": sum(item["result"] == "reapplied" for item in shown_items),
        # paused = accounts blocked at login + applications that failed
        "paused": sum(account.get("status") in ACCOUNT_STATUS for account in shown_accounts)
                  + sum(item["result"] == "failed" for item in shown_items),
        "needs_password": sum(account.get("status") in PASSWORD_ACTION_STATUSES for account in shown_accounts),
        "attention": len(shown_accounts),
        "total": len(report["accounts"]),
    }


def attention_line(summary: dict) -> str:
    verb = _plural(summary["attention"], "needs", "need")
    noun = _plural(summary["total"], "account", "accounts")
    return f'{summary["attention"]} of your {summary["total"]} {noun} {verb} attention'


def has_attention(report: dict) -> bool:
    # Caller should skip sending when this is False: nothing for the host to act on.
    return bool(attention_accounts(report))


def _issue_pill(label, background, text_color):
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;">'
        f'<tr><td bgcolor="{background}" style="background:{background};border-radius:999px;padding:4px 10px;font-family:{FONT};'
        f'font-size:12px;line-height:16px;font-weight:bold;color:{text_color};white-space:nowrap;mso-line-height-rule:exactly;">'
        f"{escape(label)}</td></tr></table>"
    )


def _status_pill(label, background, text_color):
    # Same width/height for every status so the right column lines up.
    return (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;">'
        f'<tr><td class="pill" align="center" bgcolor="{background}" style="background:{background};border-radius:999px;padding:5px 8px;font-family:{FONT};'
        f'font-size:12px;line-height:16px;font-weight:bold;color:{text_color};white-space:nowrap;text-align:center;mso-line-height-rule:exactly;">'
        f"{escape(label)}</td></tr></table>"
    )


def _status_row(details_html, label, background, text_color):
    # Details on the left, status pill on the right, vertically centred, on every screen size.
    return (
        '<tr><td style="padding:10px 0 0 0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td valign="middle" style="padding-right:12px;font-family:{FONT};font-size:13px;line-height:18px;color:#0F2233;word-break:break-word;">{details_html}</td>'
        f'<td class="pillw" width="110" valign="middle" style="width:110px;">{_status_pill(label, background, text_color)}</td>'
        "</tr></table></td></tr>"
    )


def _notice_row(title, message):
    # Full-width recommendation box: small rounded corners, light orange.
    return (
        '<tr><td style="padding:10px 0 0 0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;">'
        f'<tr><td bgcolor="{NOTICE_BACKGROUND}" style="background:{NOTICE_BACKGROUND};border:1px solid {NOTICE_BORDER};border-radius:6px;'
        f'padding:8px 12px;font-family:{FONT};font-size:12px;line-height:17px;color:{NOTICE_TEXT_COLOR};mso-line-height-rule:exactly;">'
        f'<b>{escape(title)}</b> · {escape(message)}'
        "</td></tr></table></td></tr>"
    )


def _message_html(message):
    return f'<span style="color:#5A6B7D;">{escape(message)}</span>'


def _application_html(item, text_color):
    # Block divs with fixed line-heights: <br> + mixed font sizes left a visible gap in some clients.
    details_html = (
        f'<div style="margin:0;font-size:13px;line-height:17px;font-weight:bold;color:#0F2233;mso-line-height-rule:exactly;">{escape(item["company"])}</div>'
        f'<div style="margin:0;font-size:12px;line-height:16px;color:#5A6B7D;mso-line-height-rule:exactly;">'
        f'{escape(item["type"])} · {int(item["units"])} units · {_npr(item["amount"])}</div>'
    )
    note = item.get("note") or RESULT_NOTE.get(item["result"])
    if note:
        details_html += (
            f'<div style="margin:0;padding-top:2px;font-size:12px;line-height:16px;color:{text_color};mso-line-height-rule:exactly;">'
            f'{escape(note)}</div>'
        )
    return details_html


def _account_block(account, is_last):
    border = "" if is_last else "border-bottom:1px solid #E3E8EE;"
    status_rows = []
    if account.get("status") in ACCOUNT_STATUS:
        label, background, text_color, message = ACCOUNT_STATUS[account["status"]]
        status_rows.append(_status_row(_message_html(message), label, background, text_color))
    if account.get("notice") in ACCOUNT_NOTICE:
        title, message = ACCOUNT_NOTICE[account["notice"]]
        status_rows.append(_notice_row(title, message))
    for item in account.get("items", []):
        label, background, text_color = RESULT[item["result"]]
        status_rows.append(_status_row(_application_html(item, text_color), label, background, text_color))

    return f"""
      <tr><td style="padding:14px 0;{border}">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
          <td width="40" valign="middle" style="width:40px;"><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td width="40" height="40" align="center" valign="middle" bgcolor="#EEF2F6" style="width:40px;height:40px;background:#EEF2F6;border-radius:999px;font-family:{FONT};font-size:13px;font-weight:bold;color:#33424F;">{escape(_initials(account["name"]))}</td></tr></table></td>
          <td valign="middle" style="padding-left:12px;font-family:{FONT};">
            <div style="font-size:14px;line-height:22px;font-weight:bold;color:#0F2233;mso-line-height-rule:exactly;">{escape(account["name"])}</div>
            <div style="font-size:12px;line-height:18px;color:#5A6B7D;mso-line-height-rule:exactly;">Username {escape(_mask_username(account.get("username")))}</div>
          </td>
        </tr></table>
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="ind" style="padding-left:52px;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">{"".join(status_rows)}</table>
        </td></tr></table>
      </td></tr>"""


def _issue_block(issue, is_last):
    border = "" if is_last else "border-bottom:1px solid #E3E8EE;"
    background, text_color = ISSUE_TYPE.get(issue["type"], ISSUE_TYPE["IPO"])
    return f"""
      <tr><td style="padding:14px 16px;{border}">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
          <td class="row-l" valign="top">
            <div style="padding-bottom:6px;">{_issue_pill(issue["type"], background, text_color)}</div>
            <div style="font-family:{FONT};font-size:15px;line-height:20px;font-weight:bold;color:#0F2233;padding-top:2px;word-break:break-word;">{escape(issue["name"])}</div>
            <div style="font-family:{FONT};font-size:12px;line-height:18px;color:#5A6B7D;">{escape(issue.get("detail", ""))}</div>
          </td>
          <td class="row-r" align="right" valign="top" style="font-family:{FONT};font-size:12px;line-height:18px;color:#33424F;white-space:nowrap;padding-left:12px;">Closes <strong>{escape(issue.get("closes", "-"))}</strong></td>
        </tr></table>
      </td></tr>"""


def _count_tile(count, label, background, text_color):
    return (
        f'<td width="31%" class="tile" valign="top" bgcolor="{background}" style="width:31%;background:{background};border-radius:10px;padding:14px 16px;">'
        f'<div class="num" style="font-family:{FONT};font-size:26px;line-height:30px;font-weight:bold;color:{text_color};mso-line-height-rule:exactly;">{count}</div>'
        f'<div style="font-family:{FONT};font-size:12px;line-height:16px;font-weight:bold;color:#33424F;padding-top:4px;">{label}</div></td>'
    )


def preheader(report: dict) -> str:
    summary = summarize(report)
    text = f'{summary["applied"]} applied, {summary["reapplied"]} reapplied, {summary["paused"]} paused. {attention_line(summary)}.'
    if summary["needs_password"]:
        text += (f' {summary["needs_password"]} {_plural(summary["needs_password"], "account", "accounts")} '
                 f'{_plural(summary["needs_password"], "needs", "need")} a password update.')
    return text


def subject(report: dict) -> str:
    # Unique per host + run time. Same subject => Gmail threads the mails and hides
    # repeated sections (company names) behind "show trimmed content".
    # host_name comes from the sheet: strip control characters (CR/LF would break the header).
    host_name = " ".join("".join(char if char.isprintable() else " " for char in report["host_name"]).split())
    return f'IPO run report · {host_name} · {report["run_at"]}'


def render_html(report: dict) -> str:
    summary = summarize(report)
    issues = report.get("issues", [])
    shown_accounts = attention_accounts(report)
    # 3 x 31% tiles + 2 x 3.5% gaps = 100%, so the gaps can't be squeezed to zero.
    tile_gap = '<td width="3.5%" style="width:3.5%;font-size:0;line-height:0;">&nbsp;</td>'

    issues_html = ""
    if issues:
        issue_blocks = "".join(_issue_block(issue, index == len(issues) - 1) for index, issue in enumerate(issues))
        issues_html = f"""
  <tr><td class="px" style="padding:28px 32px 0 32px;">
    <div style="font-family:{FONT};font-size:12px;line-height:16px;font-weight:bold;letter-spacing:0.08em;text-transform:uppercase;color:#5A6B7D;padding-bottom:10px;">Issues in this batch · {len(issues)}</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #E3E8EE;border-radius:10px;border-collapse:separate;">
      {issue_blocks}
    </table>
  </td></tr>"""

    account_blocks = "".join(
        _account_block(account, index == len(shown_accounts) - 1) for index, account in enumerate(shown_accounts)
    )

    return f"""<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="x-apple-disable-message-reformatting">
<meta name="format-detection" content="telephone=no,date=no,address=no,email=no">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>{escape(subject(report))}</title>
<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
<style>
  body{{margin:0;padding:0;width:100%!important;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;}}
  table{{border-collapse:collapse;mso-table-lspace:0;mso-table-rspace:0;}}
  @media only screen and (max-width:620px){{
    .outer{{padding:12px 8px!important;}}
    .px{{padding-left:18px!important;padding-right:18px!important;}}
    .h1{{font-size:21px!important;line-height:28px!important;}}
    .num{{font-size:22px!important;line-height:26px!important;}}
    .tile{{padding:12px 10px!important;}}
    .row-l{{display:block!important;width:100%!important;}}
    .row-r{{display:block!important;width:100%!important;text-align:left!important;padding:8px 0 0 0!important;}}
    .ind{{padding-left:0!important;}}
    .pillw{{width:96px!important;}}
    .pill{{font-size:11px!important;padding:5px 6px!important;}}
  }}
  @media only screen and (max-width:360px){{
    .num{{font-size:19px!important;line-height:22px!important;}}
    .tile{{padding:10px 8px!important;}}
    .pillw{{width:88px!important;}}
  }}
</style>
</head>
<body style="margin:0;padding:0;background:#F3F5F8;">

<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:#F3F5F8;opacity:0;">{escape(preheader(report))}&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;</div>

<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#F3F5F8;">
<tr><td align="center" class="outer" style="padding:32px 12px;">

<!--[if mso]><table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;background:#FFFFFF;border:1px solid #E3E8EE;border-radius:12px;border-collapse:separate;">

  <tr><td class="px" style="padding:22px 32px;border-bottom:1px solid #E3E8EE;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
      <td style="font-family:{FONT};font-size:15px;line-height:20px;font-weight:bold;color:#0B5FA5;mso-line-height-rule:exactly;">{BRAND}</td>
      <td align="right" valign="middle"><table role="presentation" cellpadding="0" cellspacing="0" border="0" align="right" style="border-collapse:separate;"><tr><td bgcolor="#E3EEF8" style="background:#E3EEF8;border:1px solid #CFE0F0;border-radius:999px;padding:4px 12px;font-family:{FONT};font-size:12px;line-height:16px;font-weight:bold;color:#00477D;white-space:nowrap;mso-line-height-rule:exactly;">Run report</td></tr></table></td>
    </tr></table>
  </td></tr>

  <tr><td class="px" style="padding:28px 32px 0 32px;">
    <h1 class="h1" style="margin:0;font-family:{FONT};font-size:24px;line-height:32px;font-weight:bold;color:#0F2233;mso-line-height-rule:exactly;">Today’s run for {escape(report["host_name"])}</h1>
    <p style="margin:8px 0 0 0;font-family:{FONT};font-size:14px;line-height:22px;color:#4A5A6B;mso-line-height-rule:exactly;">Your MeroShare accounts were checked today. Here’s what needs a look.</p>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:14px;border-collapse:separate;">
      <tr><td bgcolor="#F2F7FC" style="background:#F2F7FC;border:1px solid #D5E5F3;border-radius:10px;padding:10px 14px;font-family:{FONT};font-size:13px;line-height:18px;color:#00477D;mso-line-height-rule:exactly;">
        Runner executed <b>{escape(report["run_at"])}</b> (GMT +5:45)
      </td></tr>
    </table>
  </td></tr>

  <tr><td class="px" style="padding:24px 32px 0 32px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;"><tr>
      {_count_tile(summary["applied"], "Applied", "#E3F6EC", "#0B6B3A")}{tile_gap}{_count_tile(summary["reapplied"], "Reapplied", "#FDF3DA", "#8A5A00")}{tile_gap}{_count_tile(summary["paused"], "Paused", "#FDE8E8", "#B42318")}
    </tr></table>
    <p style="margin:10px 0 0 0;font-family:{FONT};font-size:12px;line-height:18px;color:#5A6B7D;">{attention_line(summary)}</p>
  </td></tr>
{issues_html}
  <tr><td class="px" style="padding:28px 32px 0 32px;">
    <div style="font-family:{FONT};font-size:12px;line-height:16px;font-weight:bold;letter-spacing:0.08em;text-transform:uppercase;color:#5A6B7D;">Needs attention · {len(shown_accounts)}</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
      {account_blocks}
    </table>
  </td></tr>

  <tr><td style="padding-top:15px;font-size:0;line-height:0;">&nbsp;</td></tr>
  <tr><td class="px" bgcolor="#F7F9FB" style="background:#F7F9FB;border-top:1px solid #E3E8EE;border-radius:0 0 12px 12px;padding:22px 32px 24px 32px;font-family:{FONT};font-size:12px;line-height:18px;color:#5A6B7D;">
    This is an automated report from {BRAND}. You’re receiving it because auto-apply is enabled on your MeroShare accounts.<br><br>
    © {escape(report["run_date"][-4:])} {BRAND} · Pokhara, Nepal
  </td></tr>

</table>
<!--[if mso]></td></tr></table><![endif]-->

</td></tr>
</table>
</body>
</html>
"""


def render_text(report: dict) -> str:
    summary = summarize(report)
    lines = [
        f'{BRAND} - run report for {report["host_name"]}',
        f'Runner executed {report["run_at"]} (GMT +5:45)',
        "",
        f'Applied: {summary["applied"]}   Reapplied: {summary["reapplied"]}   Paused: {summary["paused"]}   ({attention_line(summary)})',
    ]
    if report.get("issues"):
        lines += ["", "ISSUES IN THIS BATCH"]
        for issue in report["issues"]:
            detail = f' ({issue["detail"]})' if issue.get("detail") else ""
            lines.append(f'- {issue["type"]}: {issue["name"]}{detail}, closes {issue.get("closes", "-")}')
    lines += ["", "NEEDS ATTENTION"]
    for account in attention_accounts(report):
        lines.append(f'- {account["name"]} (Username {_mask_username(account.get("username"))})')
        if account.get("status") in ACCOUNT_STATUS:
            label, _, _, message = ACCOUNT_STATUS[account["status"]]
            lines.append(f"    {label}: {message}")
        if account.get("notice") in ACCOUNT_NOTICE:
            title, message = ACCOUNT_NOTICE[account["notice"]]
            lines.append(f"    {title}: {message}")
        for item in account["items"]:
            lines.append(f'    {RESULT[item["result"]][0]}: {item["company"]} - {item["type"]}, '
                         f'{int(item["units"])} units, {_npr(item["amount"])}')
            note = item.get("note") or RESULT_NOTE.get(item["result"])
            if note:
                lines.append(f"      {note}")
    lines += ["", f"This is an automated report from {BRAND}. You're receiving it because auto-apply is enabled on your MeroShare accounts."]
    return "\n".join(lines)
