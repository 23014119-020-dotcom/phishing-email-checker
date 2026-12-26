import io
import json
import sys
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "samples")]

import make_samples  # noqa: E402
import phishing_checker as pc  # noqa: E402

REAL = ["citybank.example", "paypal.com", "google.com"]


def mail(html="", sender="Ali <ali@shop.example>", auth="mx.me.example; spf=pass; dmarc=pass", **headers):
    message = EmailMessage()
    if auth:
        message["Authentication-Results"] = auth
    message["From"] = sender
    message["Subject"] = headers.pop("subject", "Hello")
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    message.set_content(html or "Hello", subtype="html" if html else "plain")
    return message


def found(message):
    data = message if isinstance(message, bytes) else message.as_bytes()
    return [(f.severity, f.title) for f in pc.check(pc.open_email(data), REAL)]


def file_findings(name, data=b"text"):
    return [f.title for f in pc.check_attachment(pc.Attachment(name, data))]


# --- samples

@pytest.mark.parametrize("name, code, result", [
    ("1-fake-login.eml", 1, "LIKELY PHISHING"), ("2-invoice-program.eml", 1, "LIKELY PHISHING"),
    ("3-honest-newsletter.eml", 0, "NO STRONG SIGNS"), ("4-honest-colleague.eml", 0, "NO STRONG SIGNS")])
def test_samples(name, code, result, capsys):
    path = str(ROOT / "samples" / name)
    assert pc.main([path, "--protect", "citybank.example", "--format", "json"]) == code
    assert json.loads(capsys.readouterr().out)["result"].startswith(result)


def test_sample_files_match_the_script():
    for name, message in make_samples.samples():
        saved = (ROOT / "samples" / name).read_bytes().replace(b"\r\n", b"\n")
        assert saved == message.as_bytes()


# --- sender

def test_normal_email_has_no_findings():
    assert found(mail('<a href="https://shop.example/a">https://www.shop.example/a</a>')) == []


def test_dmarc_fail_is_high_and_only_the_top_header_counts():
    assert found(mail(auth="mx.me.example; dmarc=fail"))[0] == ("high", "The sender address is probably fake")
    fake_below = b"Authentication-Results: mx.me.example; dmarc=fail\n" + mail().as_bytes()
    assert found(fake_below)[0][0] == "high"


def test_text_in_brackets_is_not_a_result():
    auth = "mx.me.example; dkim=pass (was spf=fail) ; dmarc=pass"
    assert pc.open_email(mail(auth=auth).as_bytes()).auth == {"dkim": "pass", "dmarc": "pass"}


def test_spf_fail_is_fine_when_dmarc_passes():
    assert found(mail(auth="mx.me.example; spf=softfail; dkim=pass; dmarc=pass")) == []
    assert found(mail(auth="mx.me.example; spf=fail")) == [("medium", "A sender check failed")]


def test_name_that_shows_another_address_or_brand():
    assert found(mail(sender='"help@paypal.com" <x@bad.example>')) == [
        ("high", "The sender name shows a different address")]
    assert found(mail(sender="PayPal Support <x@bad.example>")) == [
        ("medium", "The sender name does not fit the address")]
    assert found(mail(sender="PayPal <service@mail.paypal.com>")) == []


@pytest.mark.parametrize("host, expected", [
    ("paypal.com", None), ("www.paypal.com", None), ("shop.example", None), ("192.0.2.1", None), ("", None),
    ("paypa1.com", ("high", "paypal.com")), ("paypall.com", ("high", "paypal.com")),
    ("papyal.com", ("high", "paypal.com")), ("secure-paypa1.example", ("high", "paypal.com")),
    ("paypal.com.login.example", ("high", "paypal.com")),
    ("paypal-help.example", ("medium", "paypal.com")), ("www.google.com.pk", ("low", "google.com"))])
def test_look_alike_domains(host, expected):
    assert pc.imitates(host, REAL) == expected


# --- links

@pytest.mark.parametrize("html, title", [
    ('<a href="https://bad.example">www.shop.example</a>', "A link shows one site and opens another"),
    ('<a href="https://shop.example@bad.example/">Open</a>', "A link hides its real site"),
    ('<a href="http://192.0.2.7/x">Open</a>', "A link goes to a bare IP address"),
    ('<a href="https://xn--shp-tna.example/">Open</a>', "A link uses special letters"),
    ('<a href="https://bit.ly/abc">Open</a>', "A short link hides the target"),
    ('<a href="javascript:alert(1)">Open</a>', "A link contains code"),
    ('<form action="https://bad.example"><input type="password"></form>', "The email asks for a password")])
def test_links(html, title):
    assert [t for _, t in found(mail(html))] == [title]


def test_links_in_plain_text_are_read():
    message = mail()
    message.set_content("Go to https://paypa1.com/login now")
    assert found(message) == [("high", "A link looks like a known site")]


def test_hidden_code_is_not_text():
    assert "urgent" not in pc.open_email(mail("<style>.urgent{}</style><p>Hi</p>").as_bytes()).text


# --- attachments

def test_attachments():
    assert file_findings("report.pdf", b"%PDF-1.7") == []
    assert file_findings("setup.exe") == ["An attachment is a program"]
    assert file_findings("invoice.PDF.exe") == ["An attachment is a program that looks like a document"]
    assert file_findings("invoice.pdf", b"MZ\x90") == ["An attachment is a program with a false name"]
    assert file_findings("list.xlsm") == ["An attachment can contain macros"]
    assert file_findings("login.html") == ["An attachment is a web page"]
    assert "An attachment name is written backwards" in file_findings("cod\u202efdp.exe")


def make_zip(name):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as file:
        file.writestr(name, "x")
    return out.getvalue()


def test_zip_files():
    assert file_findings("a.zip", make_zip("photo.jpg")) == []
    assert file_findings("a.zip", make_zip("run.js")) == ["A zip file contains a program"]
    locked = bytearray(make_zip("photo.jpg"))
    locked[locked.index(b"PK\x01\x02") + 8] |= 1  # the "locked" mark in the file list
    assert file_findings("a.zip", bytes(locked)) == ["A zip file is locked with a password"]
    assert file_findings("a.zip", b"PK\x03\x04 broken") == []


# --- output and strange input

def test_report_is_safe_to_open():
    message = mail('<a href="https://bad.example/`x`">https://shop.example</a>',
                   sender='"<img src=x>\x1b[31m" <a@bad.example>', subject="`a` | <script>")
    email = pc.open_email(message.as_bytes())
    findings = pc.check(email, REAL)
    for write in (pc.to_text, pc.to_markdown):
        out = write(email, findings)
        assert "https://" not in out and "<script" not in out and "<img" not in out and "\x1b" not in out


def test_broken_emails_do_not_crash():
    good = (ROOT / "samples" / "1-fake-login.eml").read_bytes()
    for i in range(0, len(good), 7):
        for data in (good[:i], good[i:], good[:i] + b"\xff\x00<@[" + good[i + 3:]):
            email = pc.open_email(data)
            pc.to_text(email, pc.check(email, REAL))


def test_not_an_email(tmp_path, capsys):
    empty = tmp_path / "x.eml"
    empty.write_bytes(b"")
    assert pc.main([str(empty)]) == 2
    assert pc.main([str(tmp_path / "missing.eml")]) == 2
