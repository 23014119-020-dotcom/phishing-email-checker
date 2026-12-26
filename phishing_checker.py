#!/usr/bin/env python3
"""Read a saved email (.eml) and explain the signs of phishing in it.

The program works in three steps:
  1. open    - take the email apart: sender, links, attachments, text
  2. check   - look for known tricks and create Findings
  3. report  - print them, or write them as Markdown or JSON

It never opens a link, never runs or saves an attachment, and never goes online.
"""

import argparse
import hashlib
import io
import ipaddress
import json
import re
import sys
import zipfile
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

# Names that attackers often copy. Add your own company with --protect.
PROTECTED = ["paypal.com", "microsoft.com", "google.com", "apple.com", "amazon.com",
             "facebook.com", "linkedin.com", "netflix.com", "dhl.com"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly"}
# Endings where the registered name is one part longer: shop.com.pk, not com.pk.
TWO_PART_ENDINGS = {f"{a}.{b}" for a in ("com", "co", "org", "net", "gov", "edu", "ac")
                    for b in ("pk", "uk", "in", "au", "nz", "za", "br", "tr", "jp", "ae", "sa")}
PROGRAMS = {"exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta",
            "msi", "jar", "lnk", "iso", "img", "vhd", "reg", "cpl", "dll", "chm"}
MACROS = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "ppam"}
DOCUMENTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "csv"}
PRESSURE = ["urgent", "immediately", "within 24 hours", "account will be closed", "account is suspended",
            "account has been suspended", "verify your account", "confirm your password", "final notice",
            "unusual activity", "gift card", "wire transfer"]

# ---------------------------------------------------------------- 1. open


@dataclass
class Link:
    url: str
    text: str = ""


@dataclass
class Attachment:
    name: str
    data: bytes


@dataclass
class Email:
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    senders: int = 1
    reply_to: str = ""
    auth: dict = field(default_factory=dict)  # {"spf": "pass", ...}
    auth_server: str = ""
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    text: str = ""
    asks_password: bool = False


class PageReader(HTMLParser):
    """Collects the links, the visible text and password boxes of an HTML email."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.words, self.password, self._link, self._skip = [], [], False, None, 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "area") and attrs.get("href"):
            self._link = Link(attrs["href"].strip())
            self.links.append(self._link)
        elif tag == "form" and attrs.get("action"):
            self.links.append(Link(attrs["action"].strip()))
        elif tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.password = True
        elif tag in ("style", "script"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "a":
            self._link = None
        elif tag in ("style", "script") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        self.words.append(data)
        if self._link:
            self._link.text += data


def read_auth(message):
    """Results of SPF, DKIM and DMARC, as written by the receiving mail server.
    Servers add their header at the top, so only the first one is used: a header
    lower down could have been written by the attacker."""
    headers = message.get_all("Authentication-Results") or []
    if not headers:
        return {}, ""
    first = re.sub(r"\([^()]*\)", " ", str(headers[0]))
    results = dict(re.findall(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", first.lower())[::-1])
    return results, first.split(";")[0].strip()


def part_text(part):
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:  # the email names a character set that does not exist
        return data.decode("utf-8", "replace")


def open_email(data):
    message = BytesParser(policy=policy.default).parsebytes(data)
    email = Email(subject=str(message.get("Subject", "")))
    senders = getaddresses([str(h) for h in message.get_all("From") or []])
    if senders:
        email.from_name, email.from_address = senders[0]
        email.senders = len(senders)
    reply = getaddresses([str(h) for h in message.get_all("Reply-To") or []])
    email.reply_to = reply[0][1] if reply else ""
    email.auth, email.auth_server = read_auth(message)

    words = []
    for part in message.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment":
            email.attachments.append(Attachment(name or "no name", part.get_payload(decode=True) or b""))
        elif part.get_content_type() == "text/html":
            page = PageReader()
            page.feed(part_text(part))
            email.links += page.links
            email.asks_password |= page.password
            words += page.words
        elif part.get_content_type() == "text/plain":
            text = part_text(part)
            words.append(text)
            email.links += [Link(url) for url in re.findall(r"https?://[^\s<>\"')\]]+", text)]
    email.text = " ".join(" ".join(words).split())
    return email


# --------------------------------------------------------------- 2. check

SEVERITIES = ["high", "medium", "low"]


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    seen: str
    why: str
    attack: str


SPOOFING = "T1684.002 Email Spoofing"
LINK = "T1566.002 Spearphishing Link"
ATTACHMENT = "T1566.001 Spearphishing Attachment"
DOUBLE = "T1036.007 Double File Extension"
REVERSED = "T1036.002 Right-to-Left Override"


def domain_of(address):
    return address.rpartition("@")[2].strip().lower().rstrip(".")


def registered(host):
    """mail.shop.com.pk -> shop.com.pk. Good enough for common endings."""
    parts = host.lower().rstrip(".").split(".")
    size = 3 if ".".join(parts[-2:]) in TWO_PART_ENDINGS else 2
    return ".".join(parts[-size:])


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def simple(name):
    """Undo common letter tricks, so that paypa1 and rnicrosoft look like the original."""
    for trick, real in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s")):
        name = name.replace(trick, real)
    return name


def one_change_apart(a, b):
    """True if one letter was added, removed, replaced, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) != len(b):
        return a[i:] == b[i + 1:] or a[i + 1:] == b[i:]
    return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def imitates(host, protected):
    """Return (severity, protected domain) if this host tries to look like it, or None."""
    host = host.lower()
    site = registered(host)
    if not host or is_ip(host) or site in protected:
        return None
    for real in protected:
        brand = real.split(".")[0]
        # Every word in the host: secure-paypal.login.example has secure, paypal, login.
        words = re.split(r"[.-]", host)
        if site.split(".")[0] == brand:
            return "low", real  # google.com.pk is really Google, but citybank.top may not be the bank
        if f".{real}." in f".{host}." or any(
                word != brand and (simple(word) == simple(brand) or
                                   (len(brand) >= 6 and one_change_apart(word, brand))) for word in words):
            return "high", real
        if brand in words:
            return "medium", real  # paypal-help.example, or a mail service used by the real company
    return None


def check_sender(email, protected):
    domain = domain_of(email.from_address)
    if not domain:
        yield Finding("medium", "There is no valid sender", email.from_name or "empty From",
                      "Real mail programs always write a sender address.", SPOOFING)
        return
    if email.senders > 1:
        yield Finding("medium", "There is more than one sender", f"{email.senders} addresses in From",
                      "This can confuse the check of the sender.", SPOOFING)
    if email.auth.get("dmarc") == "fail":
        yield Finding("high", "The sender address is probably fake", f"dmarc=fail, checked by {email.auth_server}",
                      f"The real {domain} did not confirm this email. Mailing lists can also cause this.",
                      SPOOFING)
    else:
        failed = [f"{k}={v}" for k, v in email.auth.items() if k != "dmarc" and v in ("fail", "softfail")]
        if failed and email.auth.get("dmarc") != "pass":
            yield Finding("medium", "A sender check failed", f"{', '.join(failed)}, checked by {email.auth_server}",
                          "The email may not come from this domain. Forwarded mail can also fail.", SPOOFING)
    copy = imitates(domain, protected)
    if copy:
        yield Finding(copy[0], "The sender domain looks like a known one", f"{domain} looks like {copy[1]}",
                      "The attacker hopes that nobody reads the address letter by letter.", SPOOFING)
    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", email.from_name)
    if shown and registered(shown[1]) != registered(domain):
        yield Finding("high", "The sender name shows a different address", f"{shown[0]}, but really {email.from_address}",
                      "Many phones show only the name.", SPOOFING)
    elif registered(domain) not in protected:
        words = re.findall(r"[a-z0-9]+", email.from_name.lower())
        named = [p for p in protected if p.split(".")[0] in words]
        if named and not copy:
            yield Finding("medium", "The sender name does not fit the address",
                          f'"{email.from_name}" writes from {domain}', f"{named[0]} would use its own domain.", SPOOFING)
    reply = domain_of(email.reply_to)
    if reply and registered(reply) != registered(domain):
        yield Finding("low", "Answers go to another domain", f"from {domain}, answers to {reply}",
                      "Common in newsletters, but also in payment fraud.", SPOOFING)


def check_links(email, protected):
    for link in email.links:
        scheme = link.url.split(":", 1)[0].lower()
        if scheme in ("javascript", "data"):
            yield Finding("high", "A link contains code", link.url[:60], "Normal links open a website.", LINK)
        if scheme not in ("http", "https"):
            continue
        host = host_of(link.url)
        shown = re.fullmatch(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/?#:].*)?", link.text.strip().lower())
        if shown and registered(shown[1]) != registered(host):
            yield Finding("high", "A link shows one site and opens another", f"shows {shown[1]}, opens {host}",
                          "The visible text is only text. The real target is different.", LINK)
        if host and "@" in urlsplit(link.url).netloc:
            yield Finding("high", "A link hides its real site", f"{link.url[:80]} opens {host}",
                          "Browsers ignore everything before the @.", LINK)
        copy = imitates(host, protected)
        if copy:
            yield Finding(copy[0], "A link looks like a known site", f"{host} looks like {copy[1]}",
                          "The page behind it can be a copy that steals the password.", LINK)
        if host.startswith("xn--") or ".xn--" in host:
            yield Finding("medium", "A link uses special letters", host,
                          "Some foreign letters look exactly like English ones.", LINK)
        if is_ip(host):
            yield Finding("medium", "A link goes to a bare IP address", host, "Real companies use a name.", LINK)
        if registered(host) in SHORTENERS:
            yield Finding("low", "A short link hides the target", host, "You cannot see where it goes.", LINK)
    if email.asks_password:
        yield Finding("high", "The email asks for a password", "password box inside the email",
                      "No honest company does this.", LINK)


def extension(name):
    return name.rpartition(".")[2].strip().lower() if "." in name else ""


def check_attachment(item):
    name, data = item.name, item.data
    ending = extension(name)
    if "\u202e" in name:
        yield Finding("high", "An attachment name is written backwards", name,
                      "A hidden character turns the name around, so exe can look like pdf.", REVERSED)
    if ending in PROGRAMS:
        double = extension(name.rpartition(".")[0]) in DOCUMENTS
        yield Finding("high", "An attachment is a program" + (" that looks like a document" if double else ""), name,
                      "Opening it runs code on the computer.", DOUBLE if double else ATTACHMENT)
    elif data[:2] == b"MZ" or data[:4] == b"\x7fELF":
        yield Finding("high", "An attachment is a program with a false name", name,
                      "The content is a program, whatever the name says.", ATTACHMENT)
    elif ending in MACROS:
        yield Finding("medium", "An attachment can contain macros", name,
                      "Macros are small programs inside Office files.", ATTACHMENT)
    elif ending in ("html", "htm", "svg", "xhtml"):
        yield Finding("medium", "An attachment is a web page", name,
                      "It can show a false login page without any website.", ATTACHMENT)
    if data[:4] == b"PK\x03\x04":
        try:
            entries = zipfile.ZipFile(io.BytesIO(data)).infolist()  # reads the list, unpacks nothing
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            entries = []
        if any(entry.flag_bits & 1 for entry in entries):
            yield Finding("medium", "A zip file is locked with a password", name,
                          "Virus scanners cannot look inside.", ATTACHMENT)
        inside = [entry.filename for entry in entries if extension(entry.filename) in PROGRAMS]
        if inside:
            yield Finding("high", "A zip file contains a program", f"{name} contains {inside[0]}",
                          "The zip hides the program from a quick look.", ATTACHMENT)


def check(email, protected):
    findings = [*check_sender(email, protected), *check_links(email, protected)]
    for item in email.attachments:
        findings += check_attachment(item)
    words = f"{email.subject} {email.text}".lower()
    pressure = [p for p in PRESSURE if p in words]
    if pressure:
        findings.append(Finding("low", "The text puts pressure on the reader", ", ".join(pressure[:4]),
                                "Hurry stops people from thinking. Honest mail does this sometimes too.",
                                "T1566 Phishing"))
    findings = list(dict.fromkeys(findings))  # the same link often appears twice
    return sorted(findings, key=lambda f: SEVERITIES.index(f.severity))


def is_suspicious(findings):
    return any(f.severity != "low" for f in findings) or len(findings) > 1


def verdict(findings):
    """No result is called "safe": a careful attacker leaves no sign here."""
    if any(f.severity == "high" for f in findings):
        return "LIKELY PHISHING"
    if is_suspicious(findings):
        return "SUSPICIOUS"
    return "NO STRONG SIGNS (this does not prove that it is safe)"


# -------------------------------------------------------------- 3. report


def clean(text):
    """Everything here was written by a possible attacker. Links are made
    unclickable, and characters that control the screen or Markdown are removed."""
    text = "".join(c if c.isprintable() and c not in "`<>|" else "?" for c in str(text))[:160]
    text = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", text)
    return re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)


def facts(email):
    checks = ", ".join(f"{k}={v}" for k, v in email.auth.items()) or "not in this file"
    yield "Subject", clean(email.subject) or "(empty)"
    yield "From", clean(f"{email.from_name} ({email.from_address})")
    yield "Sender checks", clean(checks)
    yield "Links", str(len(email.links))
    for item in email.attachments:
        yield "Attachment", f"{clean(item.name)}, SHA-256 {hashlib.sha256(item.data).hexdigest()}"


def to_text(email, findings):
    lines = [f"Result: {verdict(findings)}", ""] + [f"  {k}: {v}" for k, v in facts(email)]
    for f in findings:
        lines += ["", f"[{f.severity.upper()}] {f.title}", f"  seen    {clean(f.seen)}", f"  why     {clean(f.why)}",
                  f"  ATT&CK  {f.attack}"]
    return "\n".join(lines) + "\n"


def to_markdown(email, findings):
    lines = ["# Email check", "", f"**Result: {verdict(findings)}**", ""]
    lines += [f"- {k}: `{v}`" for k, v in facts(email)]
    for number, f in enumerate(findings, 1):
        lines += ["", f"## {number}. {f.title}", "", f"- Severity: {f.severity}", f"- Seen: `{clean(f.seen)}`",
                  f"- Why it matters: {clean(f.why)}", f"- MITRE ATT&CK: {f.attack}"]
    return "\n".join(lines) + "\n"


def to_json(email, findings):
    return json.dumps({
        "result": verdict(findings), "subject": email.subject, "from": email.from_address,
        "sender_checks": email.auth, "links": [link.url for link in email.links],
        "attachments": [{"name": a.name, "sha256": hashlib.sha256(a.data).hexdigest()} for a in email.attachments],
        "findings": [vars(f) for f in findings]}, indent=2) + "\n"


FORMATS = {"text": to_text, "markdown": to_markdown, "json": to_json}


def main(argv=None):
    cli = argparse.ArgumentParser(description="Explain the signs of phishing in a saved email.")
    cli.add_argument("email", help="path to an .eml file, or - for standard input")
    cli.add_argument("--protect", action="append", default=[], metavar="DOMAIN",
                     help="your own domain, to find look-alikes of it. Can be repeated")
    cli.add_argument("--format", choices=FORMATS, default="text")
    args = cli.parse_args(argv)
    try:
        data = sys.stdin.buffer.read() if args.email == "-" else Path(args.email).read_bytes()
    except OSError as error:
        print(f"Cannot read the email: {error}", file=sys.stderr)
        return 2
    email = open_email(data)
    if not email.from_address and not email.subject and not email.text:
        print("This does not look like an email file (.eml).", file=sys.stderr)
        return 2
    findings = check(email, [d.lower().strip(".") for d in args.protect] + PROTECTED)
    sys.stdout.write(FORMATS[args.format](email, findings))
    return 1 if is_suspicious(findings) else 0


if __name__ == "__main__":
    sys.exit(main())
