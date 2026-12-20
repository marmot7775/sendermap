# Who handles email for medium.com?

**10 services handle email for medium.com. 4 things need fixing.**

Google Workspace receives the domain's mail and has a DKIM key in place to sign it.

Six other services are set up to send as the domain: two transactional (Amazon SES, SendGrid), two support and CRM (Intercom, Zendesk), two commerce and apps (KnowBe4, Tipalti); three more are likely from a DKIM key name alone (Cloudflare Email Routing, Kit, Mandrill).

DMARC reports go to Valimail.

## Who handles your email

Each service below receives or sends email for medium.com.

Receives your mail: your MX records deliver the domain's mail there.

Set up to send: its records for sending are in your DNS.

Likely sends: one clue points to it, such as a key named for it.

- **Google Workspace** (Mailbox): receives your mail; setup incomplete
- **Amazon SES** (Transactional): set up to send
- **Intercom** (Support and CRM): set up to send; setup complete
- **KnowBe4** (Commerce and apps): set up to send
- **SendGrid** (Transactional): set up to send; setup complete
- **Tipalti** (Commerce and apps): set up to send
- **Zendesk** (Support and CRM): set up to send; setup complete
- **Cloudflare Email Routing** (Mailbox): likely sends; from: DKIM key
- **Kit** (Marketing): likely sends; from: DKIM key
- **Mandrill** (Transactional): likely sends; from: DKIM key

## What to fix

Problems found in the setup, most serious first.

1. **Seven DKIM keys at medium.com are 1024-bit: google (Google Workspace), s2 (SendGrid), smtpapi (SendGrid), intercom (Intercom), cka (Kit), mandrill (Mandrill) and mx** (warning)

   Some receivers already treat 1024-bit RSA keys as weak. Rotate to 2048-bit.

2. **The SendGrid key smtpapi at email.medium.com is 1024-bit** (warning)

   Some receivers already treat 1024-bit RSA keys as weak. Rotate to 2048-bit.

3. **Google Workspace at mail.medium.com has no SPF** (warning)

   Its documented setup needs it and the map shows it missing: no SPF record.

4. **Google Workspace at mail.medium.com shows no key at its default selector** (warning)

   At mail.medium.com, the default selector holds no key: no key at google._domainkey, a name that does not exist. Google Workspace lets an admin choose the selector name, so its key may sit under a name the map did not ask. If DKIM was never turned on for Google Workspace, the mail it sends as the domain is unsigned and can pass DMARC only through SPF. If it signs under another selector name, nothing is wrong: check the name in its admin console or in the DKIM-Signature of a message it sent.

## Good to know

Nothing to change here. These explain what the map shows.

- **The smtpapi key at medium.com and the smtpapi key at email.medium.com are the same key**. They publish one public key, fp 303963420cfee1c6, so one private key signs for all of them, and replacing the key at one selector leaves it live at the others.
- **Cloudflare Email Routing at medium.com has no SPF**. Its documented setup needs it and the map shows it missing: the record does not authorize _spf.mx.cloudflare.net. The map shows this service only as likely, so check it still sends first.

## The proof, service by service

The DNS records behind each service above, for anyone who wants to check them.

MX: where the domain's mail is delivered.

SPF: the list of servers allowed to send as the domain.

DKIM: a signature key that proves mail really came from the domain.

Bounce CNAME: lets a service handle bounced mail under the domain's name.

### Google Workspace

Mailbox · receives your mail

- MX: aspmx.l.google.com, alt1.aspmx.l.google.com and 3 more
- SPF: include:_spf.google.com
- MX for a subdomain's mail: aspmx.l.google.com, alt1.aspmx.l.google.com and 3 more at mail.medium.com
- DKIM key: google (1024 bit, named for it)
- Setup: incomplete: SPF missing at mail.medium.com, DKIM not checked (the default selector holds no key: no key at google._domainkey, a name that does not exist. Google Workspace lets an admin choose the selector name, so its key may sit under a name the map did not ask) at mail.medium.com

### Amazon SES

Transactional · set up to send

- SPF: include:amazonses.com

### Intercom

Support and CRM · set up to send

- DKIM key: intercom (1024 bit, by CNAME)
- Bounce CNAME: outbound.intercom.medium.com
- Setup: complete

### KnowBe4

Commerce and apps · set up to send

- SPF: include:_spf.psm.knowbe4.com

### SendGrid

Transactional · set up to send

- SPF: include:sendgrid.net
- DKIM keys: s1 2048 bit, s2 1024 bit (by CNAME)
- MX for bounces: mx.sendgrid.net at email.medium.com
- SPF ranges: ip4:149.72.137.151, ip4:149.72.133.6 and 32 more at email.medium.com
- DKIM keys: smtpapi (both 1024 bit, named for it) at medium.com and email.medium.com
- Setup: complete

### Tipalti

Commerce and apps · set up to send

- SPF: include:spf.tipalti.com

### Zendesk

Support and CRM · set up to send

- SPF: include:mail.zendesk.com at medium.com and help.medium.com
- DKIM keys: zendesk1, zendesk2 (both 2048 bit, by CNAME)
- MX for bounces: mail-pod-23.int.zendesk.com at help.medium.com
- Setup: complete

### Cloudflare Email Routing

Mailbox · likely sends

- DKIM key: cf2024-1 (2048 bit, named for it)
- Setup: incomplete: SPF missing

### Kit

Marketing · likely sends

- DKIM key: cka (1024 bit, named for it)

### Mandrill

Transactional · likely sends

- DKIM key: mandrill (1024 bit, named for it)
- Setup: complete

## Not matched to a service

These records point somewhere Sendermap does not recognise: a service it does not know yet, or your own servers.

- CNAME at link: `custom.bnc.lt`, from `link.medium.com CNAME custom.bnc.lt`
- DKIM key: `mx`, from `mx._domainkey.medium.com TXT k=rsa; p=MIGfMA0GCSqG..., 1024-bit, fp ed9c30e7c3b40a07`

## Looked for and not found

Records Sendermap looked for and did not find.

- DKIM keys at help.medium.com: no selectors exist: _domainkey.help.medium.com does not exist, so the 30-name sweep was skipped; the 11 names its MX, SPF and delegations point to were asked as a check, and none exists (RFC 8020 section 5)
  - `_domainkey.help.medium.com TXT no such name`
  - `sendermap-wildcard-check._domainkey.help.medium.com TXT no such name`
- DKIM keys at mail.medium.com: selectors exist but none of the 34 names asked is one
  - `_domainkey.mail.medium.com TXT no record of this type`
- DKIM keys at read.medium.com: no selectors exist: _domainkey.read.medium.com does not exist, so the 27-name sweep was skipped; the 8 names its MX, SPF and delegations point to were asked as a check, and none exists (RFC 8020 section 5)
  - `_domainkey.read.medium.com TXT no such name`
  - `sendermap-wildcard-check._domainkey.read.medium.com TXT no such name`

## How this was checked

Checked 2026-11-14 06:40 UTC: 675 DNS lookups in 0.0 s over Google DNS over HTTPS.

- At medium.com: 126 possible DKIM key names, 25 service record names, 1 web page.
- At email.medium.com: 27 possible DKIM key names.
- At help.medium.com: 11 possible DKIM key names.
- At mail.medium.com: 34 possible DKIM key names.
- At read.medium.com: 8 possible DKIM key names.

Not checked:

- DKIM selectors at email.medium.com: 95 of 122 not asked. The first 27 were asked, plus any the name's own SPF, MX or delegation points to (cap 27).
- DKIM selectors at mail.medium.com: 92 of 126 not asked. The first 27 were asked, plus any the name's own SPF, MX or delegation points to (cap 27).

Not run:

- the website. Web checks were turned off.
- certificate transparency, crt.sh. Read only when the certificate log is asked for (it also holds expired certificates).
