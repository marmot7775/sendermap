# Who handles email for example.com?

No sending service shows in DNS for example.com: a null MX that says it accepts no mail, no sender in SPF, and a wildcard that answers every DKIM name.

## Good to know

Nothing to change here. These explain what the map shows.

- **The domain accepts no mail**. It publishes a null MX record, which tells senders it receives no email.
- **Every name under _domainkey.example.com answers with a key**. A wildcard record makes every selector look published, so keys there say nothing about which services sign for the domain.

## How this was checked

Checked 2026-10-12 01:25 UTC: 210 DNS lookups in 0.0 s over Google DNS over HTTPS.

- At example.com: 25 service record names, 2 web pages.

Not run:

- certificate transparency, crt.sh. Read only when the certificate log is asked for (it also holds expired certificates).
