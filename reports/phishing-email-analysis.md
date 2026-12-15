# Phishing Email Analysis: Credential Harvesting Lure

A Tier 1 analyst investigation of a phishing email. It shows how I read the
headers, judge the sender, pull out indicators, and decide what to do.

The sample below is synthetic. I built it for this writeup. It imitates a
Microsoft 365 notice, and it is not a real email. Every address, link, and IP
is defanged: `hxxp` for `http`, `[.]` for `.`, and `[@]` for `@`. Never click a
defanged link.

- Report ID: PH-2026-0001
- Analyst: Orlando Del Valle Sanchez
- Date: 2026-12-02
- Classification: TLP:CLEAR (synthetic training sample)

## 1. Executive summary

A user received an email that claims their Microsoft 365 password expires today
and tells them to click a link to keep their account. The email is a credential
phishing attempt. It fakes a Microsoft sender, uses a lookalike domain, fails SPF
and DMARC, has no DKIM signature, and sends the user to a fake login page on a
foreign domain. The goal is to steal the user's password.

- Verdict: Malicious. Credential phishing.
- Confidence: High.
- Recommended action: Block the sender and domains, pull the email from all
  inboxes, and reset the password of anyone who clicked.

## 2. The email (defanged)

```
From: "Microsoft 365 Support" <support[@]micr0soft-m365[.]com>
Reply-To: helpdesk[@]account-verify[.]ru
Return-Path: <bounce[@]mailer-3x[.]top>
To: orlando[@]example-corp[.]com
Date: Wed, 2 Dec 2026 03:11:04 +0000
Subject: [Action Required] Your password expires today

Received: from mailer-3x[.]top (unknown [45.133.1.XX])
  by mx.example-corp[.]com
Authentication-Results: mx.example-corp[.]com;
  spf=fail (sender IP is 45.133.1.XX)
    smtp.mailfrom=mailer-3x[.]top;
  dkim=none;
  dmarc=fail (p=reject) header.from=micr0soft-m365[.]com

---
Dear User,

Our records show that your Microsoft 365 password expires TODAY.
To avoid losing access to your email, you must verify your account
within 24 hours.

  Verify your account here:
  hxxps://m365-verify[.]account-verify[.]ru/login?user=orlando

Failure to act will result in permanent account suspension.

Microsoft 365 Support Team
```

## 3. Header analysis

The headers are where the lie shows. A real Microsoft email would come from a
Microsoft domain and pass authentication. This one does neither.

| Check | Finding | What it means |
|---|---|---|
| From display name | "Microsoft 365 Support" | Anyone can set this. It is not proof. |
| From domain | `micr0soft-m365[.]com` | Lookalike. The "o" in Microsoft is a zero. |
| Reply-To | `account-verify[.]ru` | Replies go to a different, foreign domain. |
| Return-Path | `mailer-3x[.]top` | A third unrelated domain. Bulk-sender sign. |
| SPF | fail | The sending IP is not allowed to send for that domain. |
| DKIM | none | The message is not signed. |
| DMARC | fail (p=reject) | Fails alignment. Policy says reject, so it should be blocked. |

The three different domains across From, Reply-To, and Return-Path are a strong
signal. Legitimate senders are consistent. A mismatch like this is typical of a
phishing kit that sends from one place and collects replies in another.

## 4. Red flags in the body

- Urgency and a deadline: "expires TODAY", "within 24 hours". Pressure is a
  classic phishing tactic to stop the user from thinking.
- Threat of loss: "permanent account suspension".
- Generic greeting: "Dear User", not the user's name.
- The link text and the real URL do not match the brand. The link points to
  `account-verify[.]ru`, not to Microsoft.
- The whole message exists to get one click on one link.

## 5. Indicators of compromise (IOCs)

| Type | Value (defanged) | Note |
|---|---|---|
| Sender domain | `micr0soft-m365[.]com` | Lookalike of microsoft.com. |
| Reply-To domain | `account-verify[.]ru` | Collects replies and hosts the fake page. |
| Return-Path domain | `mailer-3x[.]top` | Bulk sending infrastructure. |
| URL | `hxxps://m365-verify[.]account-verify[.]ru/login` | Fake login page. |
| Sender IP | `45.133.1.XX` | Source of the message. Check against threat intel. |

In a real case I would submit these to a sandbox and a threat-intel service
(such as VirusTotal or URLScan) to confirm and to find related infrastructure.
I would do that in a safe, isolated environment, never from my normal machine.

## 6. MITRE ATT&CK mapping

- T1566.002 Phishing: Spearphishing Link. The core technique: a link in an email
  that leads to a credential-harvesting page.
- T1078 Valid Accounts: the attacker's goal. Stolen credentials let them log in
  as the user later.

## 7. Recommended actions

Immediate:
1. Quarantine or delete the email from every mailbox that received it.
2. Block the three sender domains and the URL at the email gateway and proxy.
3. Block the sender IP at the firewall.

If a user clicked or entered credentials:
4. Reset that user's password at once and revoke active sessions.
5. Check sign-in logs for logins from unusual locations or IPs.
6. Enable or confirm multi-factor authentication on the account.

Follow-up:
7. Report the sample to the email security team and threat intel.
8. Warn users about this specific lure, without blaming the person who clicked.

## 8. How I reached the verdict

I did not rely on how the email looked. I checked the headers. The From domain
is a lookalike, the Reply-To and Return-Path point elsewhere, SPF and DMARC
fail, and there is no DKIM signature. The body uses urgency and a threat to push
a single click to a foreign domain pretending to be a Microsoft login. Every
signal points one way. That is why the verdict is malicious with high confidence.

## 9. Lessons

- The headers tell the truth. The display name does not.
- DMARC "fail" with a policy of reject should have blocked this. A finding like
  that is also a sign the organization's email filtering needs review.
- The safest user habit: never log in from an email link. Go to the site
  directly.
