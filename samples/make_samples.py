#!/usr/bin/env python3
"""Make the four sample emails. All people, companies and domains are made up:
they use .example names, which can never be real websites. The "program" in the
second sample is a line of plain text."""

from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = "Authentication-Results"


def message(sender, subject, checks, text, html=None, reply_to=None):
    mail = EmailMessage()
    mail[RESULTS] = f"mx.citybooks.example; {checks}"
    mail["From"], mail["To"], mail["Subject"] = sender, "sara@citybooks.example", subject
    mail["Date"] = "Sat, 26 Dec 2026 09:00:00 +0500"
    if reply_to:
        mail["Reply-To"] = reply_to
    mail.set_content(text)
    if html:
        mail.add_alternative(html, subtype="html")
    for part in mail.walk():  # a fixed boundary keeps the files the same every time
        if part.is_multipart():
            part.set_boundary("sample-boundary")
    return mail


def samples():
    yield "1-fake-login.eml", message(
        "City Bank Support <help@cltybank.example>", "Urgent: your account is suspended",
        "spf=pass; dkim=pass; dmarc=pass", "Verify your account within 24 hours.",
        '<p>Unusual activity was found. Verify your account within 24 hours:</p>'
        '<a href="https://citybank.example.login-check.example/a">https://citybank.example/login</a>')
    mail = message("Accounts <accounts@supplier.example>", "Invoice 4471",
                   "spf=softfail; dkim=none; dmarc=fail", "Please pay the attached invoice today.",
                   reply_to="accounts@paynow.example")
    mail.add_attachment(b"This is harmless sample text, not a program.\n", maintype="application",
                        subtype="octet-stream", filename="invoice-4471.pdf.exe")
    mail.set_boundary("sample-boundary")
    yield "2-invoice-program.eml", mail
    yield "3-honest-newsletter.eml", message(
        "Book News <news@booknews.example>", "Ten new books for January",
        "spf=pass; dkim=pass; dmarc=pass", "Read the list on our site.",
        '<p>Read the list on <a href="https://www.booknews.example/january">our site</a>.</p>',
        reply_to="team@booknews-mail.example")
    yield "4-honest-colleague.eml", message(
        "Ali Khan <ali@citybooks.example>", "Meeting on Monday", "spf=pass; dkim=pass; dmarc=pass",
        "Hi Sara, can we meet on Monday at 10? The plan is at https://docs.citybooks.example/plan . Ali")


if __name__ == "__main__":
    for name, mail in samples():
        (HERE / name).write_bytes(mail.as_bytes())
