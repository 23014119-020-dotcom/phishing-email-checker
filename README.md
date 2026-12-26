# Phishing Email Checker

Save a strange email as a file, give it to this tool, and it explains in plain words what is
wrong with it. One Python file, no packages to install.

## The problem

"Is this email real?" is one of the most common questions a help desk or SOC gets. Answering it by
hand means reading raw headers, comparing links and looking at attachments, without clicking
on anything by mistake. This tool does the first look in a second and gives the reasons.

## Try it

You need Python 3.11 or newer.

```bash
python phishing_checker.py samples/1-fake-login.eml --protect citybank.example
```

```text
Result: LIKELY PHISHING

  Subject: Urgent: your account is suspended
  From: City Bank Support (help@cltybank[.]example)
  Sender checks: dmarc=pass, dkim=pass, spf=pass

[HIGH] The sender domain looks like a known one
  seen    cltybank[.]example looks like citybank[.]example
  why     The attacker hopes that nobody reads the address letter by letter.
  ATT&CK  T1684.002 Email Spoofing

[HIGH] A link shows one site and opens another
  seen    shows citybank[.]example, opens citybank[.]example[.]login-check[.]example
...
```

This sample passes SPF, DKIM and DMARC. Attackers can set those up for their own look-alike
domain, so "all checks passed" does not mean "honest".

To check a real email, use "Download message" or "Save as" in your mail program to get an `.eml`
file. Real emails contain private data, so do not upload them to a public place.

| Option | Meaning |
| --- | --- |
| `--protect your-company.com` | also find look-alikes of your own domain |
| `--format text`, `markdown` or `json` | output style |

Exit code: 0 no strong signs, 1 suspicious or likely phishing, 2 the file could not be read.

## What it checks

| Area | Signs | MITRE ATT&CK |
| --- | --- | --- |
| Sender | failed DMARC, look-alike domain, a name that shows another address, a different reply address | [T1684.002](https://attack.mitre.org/techniques/T1684/002/) |
| Links | text shows one site and opens another, look-alikes, `@` tricks, bare IP address, special letters, short links, password boxes | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) |
| Attachments | programs, `invoice.pdf.exe`, false file types, macros, web pages, locked zips, programs inside zips | [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1036.007](https://attack.mitre.org/techniques/T1036/007/) |
| Text | words that create pressure (counts only a little) | T1566 |

## Safe by design

- It never opens a link, never runs, saves or unpacks an attachment, and never goes online.
- Links in the report are changed to `hxxps://bad[.]example`, so nobody clicks them by mistake.
- The report shows a SHA-256 of each attachment. You can search for that instead of uploading
  a file that may be private.
- Only the top `Authentication-Results` header is used. The attacker can write the ones below.

## Limits

- No result is called "safe". A careful attacker, or a real account that was stolen, leaves none
  of these signs.
- It makes mistakes in both directions. Newsletters use tracking links, and mailing lists can
  fail DMARC. A person decides.
- It was tested on made-up emails, not on a large collection of real ones, so there is no
  accuracy number.
- If your mail server does not add its own check result, a false one from the sender could be read.
- The pressure words are English only.

## Samples

All four samples are made up by [samples/make_samples.py](samples/make_samples.py). Their
`.example` domains can never be real websites, and the "program" is a line of plain text.

## Tests

```bash
pip install pytest
python -m pytest
```

They also feed the tool hundreds of broken emails to check that it does not crash.

## How it was built

Built with help from an AI assistant (Claude).

## Copyright

Copyright 2026 Muhammad Qasim Imtiaz. All rights reserved.
