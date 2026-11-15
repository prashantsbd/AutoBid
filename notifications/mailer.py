"""
Gmail SMTP sender (App Password). Settings come from the SMTP_* env vars.

Deliverability: From is always the authenticated SMTP_USERNAME, so Gmail's
SPF/DKIM/DMARC line up; a different From address is the fastest way into spam.
Every mail is multipart/alternative (plain text + HTML).
"""

import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid


def mail_enabled() -> bool:
    return os.getenv("MAIL_ENABLED", "false").strip().lower() == "true"


def send_mail(recipient: str, subject: str, html: str, text: str) -> bool:
    """Send one email. Returns False on any failure and never raises, so a
    mail problem can't stop the batch. Never prints the password or the
    server's error text."""
    username = os.getenv("SMTP_USERNAME")
    host = os.getenv("SMTP_HOST", "smtp.gmail.com")
    port = int(os.getenv("SMTP_PORT", "587"))
    security = os.getenv("SMTP_SECURITY", "starttls").lower()
    timeout_seconds = int(os.getenv("SMTP_TIMEOUT", "20"))
    if not username or not os.getenv("SMTP_PASSWORD") or not recipient:
        print("[mail] skipped: SMTP_USERNAME/SMTP_PASSWORD or recipient missing")
        return False

    message = EmailMessage()
    message["From"] = formataddr((os.getenv("SMTP_FROM_NAME", "IPO Auto-Apply"), username))
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=username.rsplit("@", 1)[-1])
    message["Reply-To"] = os.getenv("SMTP_REPLY_TO") or username
    message["List-Unsubscribe"] = f"<mailto:{username}?subject=unsubscribe>"
    message.set_content(text)
    message.add_alternative(html, subtype="html")

    tls_context = ssl.create_default_context()
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=timeout_seconds, context=tls_context)
        else:
            server = smtplib.SMTP(host, port, timeout=timeout_seconds)
            server.starttls(context=tls_context)
        with server:
            server.login(username, os.getenv("SMTP_PASSWORD"))
            refused_recipients = server.send_message(message)
        if refused_recipients:
            print(f"[mail] refused for {len(refused_recipients)} recipient(s)")
            return False
        return True
    except smtplib.SMTPAuthenticationError as error:
        print(f"[mail] auth failed (code {error.smtp_code})")
    except Exception as error:
        print(f"[mail] failed: {type(error).__name__}")
    return False
