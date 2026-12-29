# Changelog

Every release of Sendermap, newest first. The JSON a map gives keeps the `sendermap/1` contract:
it grows by addition only.

To release: rename Unreleased to the version (`## 0.1.0`), set the same version in `server.json`
(three places), commit, and push the tag `v0.1.0`.
The publish workflow builds from the tag, takes that section as the release notes, publishes to
PyPI, makes the GitHub release and lists the version in the MCP registry; a tag with no section
fails before anything is published.

## Unreleased

- Five more subprocessor-name proofs now cite a customer's subprocessor list in place of a
  homepage: AWeber, Barracuda, Omnivery/Mailkit, Proton Mail and Zoho Campaigns. Only DuoCircle
  still cites a homepage.

## 0.1.21 (2026-12-20)

- 34 more subprocessor-name proofs now cite a real subprocessor list on a customer's site, each
  read and checked for the name in a listing row, in place of a homepage. Six still cite a
  homepage (AWeber, Barracuda, DuoCircle, Omnivery/Mailkit, Proton Mail, Zoho Campaigns).

## 0.1.20 (2026-12-20)

- `sendermap DOMAIN --since old.json` reports what changed since a map saved with `--json`:
  services added, gone or with a new tier, names a service is now or no longer found at, and risks
  and warnings new or cleared. A service the earlier map found through a source this run did not
  check or could not trust (the website, the subdomains, the certificate logs, a DKIM selector the
  early stop skipped, a failed lookup) is listed as not checked this time, never as gone, and the
  other way round as new to the map. The text and Markdown views add a section after the map, and
  `--json` adds a top-level `changes` block, described in the schema. A `--since` file that is
  missing, not JSON, not a sendermap/1 map or a map of another domain exits 2 before any lookup.
  Command line only; without `--since` the output is unchanged.

## 0.1.19 (2026-12-20)

- DMARC report addresses for a name with no DMARC record of its own come from the record the DNS
  tree walk finds (RFC 9989 section 4.10): the organizational domain's, or the public suffix
  domain's when that has none. They are credited with that record as evidence, the external
  destination check is asked for the name the record came from (RFC 9990 section 4), and a note
  says where the record came from.
- Amazon WorkMail is found by MX. It receives on Amazon SES's inbound hosts, so an MX at
  `inbound-smtp.<region>.amazonaws.com` with WorkMail's autodiscover CNAME at the same name is
  WorkMail's mailbox; without it the MX stays Amazon SES's.
- GoDaddy Professional Email is credited by its documented MX hosts, `smtp` and `mailstore1`
  under secureserver.net, re-proved on a customer domain. GoDaddy's email marketing bounce hosts
  under `em.secureserver.net` are its marketing product's.
- `s1` and `s2` credit SendGrid where the domain shows SendGrid, as they credit Klaviyo where it
  shows Klaviyo. Klaviyo's proof is now a customer's sending subdomain delegated to Klaviyo.
- IONOS's network AS8560 is a hosting network, so it is named as a cloud and credits nobody. IONOS
  mail is still found by its MX hosts, SPF include and DKIM.
- Twelve subprocessor-name proofs now cite another company's subprocessor page instead of a
  homepage, and a test holds the rest to that as they are re-proved.
- Gaps name the option that was off ("read only when the certificate log is asked for"), not a
  command line flag the website and MCP do not have.
- The claimed lines use the same status words as the rest of the view ("Receives your mail"),
  where they said the tier name; the JSON keeps the tier names.
- The site takes a pasted URL up to 2048 characters and judges the host as the command line does,
  and every refusal's `detail` is a sentence.
- Over MCP, a claimed item with commas is split into names, as on the command line and the API.
- DMARC: a record whose `v=` is not exactly `DMARC1`, such as `v=dmarc1`, is not read as a record
  (RFC 9989 section 4.7), and a finding says receivers ignore it. TLS-RPT `v=TLSRPTv1` and
  MTA-STS `v=STSv1` are read exactly (RFC 8460 section 3, RFC 8461 section 3.1), so `v=stsv1`
  no longer triggers a policy fetch.
- A null MX beside other MX records raises a warning instead of "The domain accepts no mail"
  next to the service that receives it (RFC 7505 section 3).
- DMARC report authorization: hosts that share only a public suffix (example.co.uk and
  vendor.co.uk) are two owners' domains, so the destination is not authorized and not credited.
  The public suffix list moves to `sendermap/suffixes.py`, shared with the engine.
- DKIM: a record whose `v=` is not DKIM1 is discarded (RFC 6376 section 3.6.1), so a DMARC record
  at a selector no longer credits a service or reads as a wildcard key.
- SPF: `+all` or a bare `all` in the domain's own include or redirect target is flagged as
  authorizing every server (RFC 7208 sections 5.2 and 6.1).
- Omnivery and Omnivery/Mailkit are one vendor, with Omnivery and Mailkit as aliases.
- A pasted URL with `?` or `#` straight after the host maps its host. The API and the MCP tool say
  a public suffix is a public suffix, as the command line does.
- A missing DKIM or SPF record "can pass DMARC only through" the other one.
- llms.txt and the README say the stream can end with a `failed` event, and what 422, 429 and 503
  mean.

## 0.1.18 (2026-12-14)

- A public suffix such as `co.uk` or `gov.uk` is refused as not a domain, as `com` already
  was. The map searched it for subdomains and reported names such as mg.co.uk, which are
  other owners' domains, as one domain's senders. Only the registries' own suffixes count:
  a host's suffix such as `github.io` is still mapped. The list comes from the
  publicsuffixlist package, a new dependency that needs no network.

## 0.1.17 (2026-12-14)

- A map no longer waits on Team Cymru before it checks the sending subdomains. The network
  owners of the ranges in SPF are the slowest answers of a map: on 2026-12-14 a first question
  to Team Cymru often took 2 to 5 seconds or got no answer, from two networks. They are now
  asked beside the DKIM sweep and the subdomains. github.com took 10 to 14 seconds before and 3
  to 6 after; the map is the same.
- A Team Cymru lookup that fails is asked once more before the range reads "network lookup
  failed". The resolver often holds the answer a moment after the first question gave up.
- Team Cymru's answers are kept for a day between the maps of one process (`dns.Remembering`),
  so the website and the MCP server ask who announces an address once. A map given its own
  resolver keeps nothing unless that resolver is wrapped the same way.
- The DKIM sweep stops when a domain's DNS servers stop answering. Some servers limit how fast
  they answer no such name and drop the rest in silence, and every dropped question waits out
  its timeout. Selector names now go out 32 at a time, and once 5 lookups under one
  `_domainkey` have failed the names not yet sent are left unasked. They are recorded in a
  `dkim` gap that says so and read as not checked in a setup, as a failed lookup does.
- `sources.dkim.sweep` is the DKIM probe with the answers left unread: the wildcard check, the
  `_domainkey` triage and the stop on a dropping zone, for a caller that reads the records
  itself. dns-audit's own selector probe can be built on it.

## 0.1.16 (2026-12-14)

- Marketo's name on a website is proven on datadoghq.com, whose subprocessor page names it.
  Its old proof, appsflyer.com's homepage, no longer does, so the proof check failed on
  2026-12-14. Nothing changes in what the map reports.
- A missing key at Google Workspace's default selector is no longer stated as "does not sign
  it" when other selectors exist at the name. Google lets an admin choose the selector name, so
  the map cannot tell another name from no key at all: the setup item reads not checked, and a
  warning, "no key shows at its default selector", says how to settle it. twilio.com,
  sendgrid.com and squarespace.com got the risk. It stays a risk where `_domainkey` holds no
  selector at all. `vendors.json` marks such a DKIM rule with `selector_chosen`.
- A mailbox or gateway in a name's MX that the SPF walk did not credit is now checked the way
  a receiver would, by asking the record about one of its sending addresses, before the map says
  it "receives the domain's mail and is not in its SPF". hubspot.com raised that risk for Google
  Workspace while its record holds Google's ranges inside HubSpot's own include. A pass is a
  claim that SPF authorizes the address; a fail keeps the risk and quotes the verdict.
- The story no longer skips a domain whose mail records match no service, such as one that runs
  its own mail servers (wikipedia.org, craigslist.org). It says DNS shows mail set up and counts
  what the map could not name: mail servers, SPF includes, addresses or ranges in SPF, DKIM
  keys and other records. Before, such a map's story held only the Not checked sentence.
- Shopify's website host `cdn.shopify.com` is proven on thirdlove.com, a Shopify store whose
  homepage loads a script or stylesheet from it. Its old proof, shopify.com's own homepage, no
  longer does, so the weekly proof check failed on 2026-11-23. Nothing changes in what the map
  reports.
- EasyDMARC's report address domain `easydmarc.com` is proven on hema.nl, whose DMARC record
  sends reports to rua.easydmarc.com. Its old proof, easydmarc.com's own DMARC record, now sends
  reports to easydmarc.asia, so the weekly proof check failed on 2026-11-30. Nothing changes in
  what the map reports.
- Symantec MessageLabs' documented setup items are proven on pages the checker can read: the MX
  host on messagelabs.com's own implementation guide, and the `spf.messagelabs.com` include on a
  Broadcom TechDocs page. Broadcom's knowledge base now loads its articles in the browser with
  JavaScript, so the old article pages read as empty and the weekly proof check failed on
  2026-12-07. Nothing changes in what the map reports.

## 0.1.15 (2026-11-13)

- Sendermap now needs dnspython 2.9.2 or later, which fixes excessive memory and CPU use when
  reading a hostile DNS answer (Dependabot alert 15). An install or upgrade pulls it in.

## 0.1.14 (2026-11-13)

- Seven services are new in the catalog, each pattern with a live proof: SendCloud, Alibaba Cloud
  Direct Mail, Alibaba Mail (with its setup, from Alibaba's own documentation), KnowBe4, Adobe
  Journey Optimizer, Vero and GreenArrow. Marketo is also named by a landing page CNAME into
  `mktoweb.com`.
- A vendor block with an empty `published_spf` list is not read for its published ranges.
  SendCloud's SPF record lists /16 ranges of Alibaba Cloud, so reading it would credit SendCloud
  with any domain that lists an address in that cloud. SendCloud is named by its include and MX.
- 23 patterns moved from pending to the catalog, each proven on a customer domain: DKIM selector
  names for Amazon SES (`ses1`, `ses2`), Customer.io (`cio`), Google Workspace (`googlemail`),
  Mailchimp (`mailchimp`), Mimecast (`mc1`), Postmark (`pm1`), Proofpoint (`proofpoint`), Sailthru
  (`sailthru2`), SendGrid (`sendgrid`), Zendesk (`zendesk`) and Zoho Mail (`zohomail`); SPF
  includes for Cheetah Digital, Cordial and Mapp; MX hosts for Amazon SES Mail Manager, Cheetah
  Digital and IONOS; Inxmail's bounce CNAME; and website scripts for Attentive and Intercom. A
  full DKIM sweep now asks 126 names, up from 114.
- Fixed: with `--stop-early-dkim`, keys and their findings are listed in the order the full sweep
  lists them. Before, two findings of the same severity could swap places between the two modes.
- The proof hunt reads the top 6,000 domains of its Tranco list, up from 2,000.
- Two more recorded domains in the test corpus: `hicloudcam.com` and `medium.com`.
- The benchmark over the same 300 domains, 0.1.13 to 0.1.14: named unknowns 901 to 808, shared
  unknown groups 68 to 58, senders found 1,437 to 1,456.
- `opentelemetry-api` is locked at 1.45.2 (Dependabot alert 14).
- ARCHITECTURE.md says what a rebound name gets from the page fetch guard: a failed TLS
  handshake, since every client checks the certificate, and no page.

## 0.1.13 (2026-11-02)

- An opt-in early stop for the DKIM probe: `map_domain(stop_early=True)` and `--stop-early-dkim`.
  The names of every service SPF, MX, CNAMEs or other records already name go first, with google,
  selector1, selector2, the generic names and the names of services whose setup needs no SPF
  include. Once every service SPF, MX and CNAMEs name at the name has a key, the rest is not
  asked; otherwise it is, less the other names of services that already have a key. A Google
  Workspace domain then asks 47 selectors, not 114. The names left unasked are in the new
  `Checked.dkim_skipped` field and a gap of the new kind `dkim_stopped`, so they read as not
  checked, never as not found or as failed. The default, and the website and MCP tool, still ask
  every selector.
- A bare `all` in SPF is `+all` (RFC 7208, section 4.6.2) and is now flagged as authorizing every
  server. Only the first `all` decides, so `-all +all` is not flagged.
- An authorizing SPF term that matches every address of a family is the same risk as `+all`:
  `ip4:0.0.0.0/0`, `ip6:::/0`, or an `a` or `mx` term with prefix length 0 (`a/0`, `mx//0`), in
  the domain's record or one of its own includes. The title says which family: every IPv4
  server, every IPv6 server, or every server.
- A DMARC report address outside the domain is credited only when its domain authorizes it, as
  receivers check (RFC 9990 section 4, RFC 9991 section 5): a `v=DMARC1` record at
  `<domain>._report._dmarc.<report domain>`, which is now asked once per outside report host and
  kept as the claim's supporting evidence. Without one the address is not credited and the map
  warns that it is not authorized; an authorizing record that points reports at another host is
  the same warning. A lookup that fails is a gap and the address stays credited. A host that
  ends in the same two labels as the domain (two names under example.com, or under co.uk) and
  has no authorization gets a note instead, since the two may be one organizational domain.
- Internationalized names are encoded with IDNA 2008 and UTS 46, non-transitional, as browsers
  and registries do, through the `idna` package, now a direct dependency (httpx already pulled
  it in). `faß.de` maps `xn--fa-hia.de`, not `fass.de`; the same goes for final sigma
  (`βόλος.com`) and joiners in Indic and Persian names. A name IDNA 2008 refuses for a symbol,
  such as `i❤.ws`, is still encoded as browsers encode it; a joiner where none is allowed, or a
  label that breaks the bidi rule, is now "not a domain". ASCII names are unchanged.
- Two DMARC records, or two TLS-RPT records, at one name are no policy: no report address in them
  is credited, and the map raises a risk. `v=DMARC10` is not a DMARC record.
- A range after `all` in a service's own SPF record is no longer counted as published by it.
- The website answers 503 for a domain whose own records could not be read, as the command line
  exits 3 and the MCP tool errors, and does not cache that map. The stream says why a map was
  refused.
- `--claimed-file` with a file that is not UTF-8 text exits 2 with a message, not a traceback.
- README no longer carries a release number, and says what makes a service Likely.

## 0.1.12 (2026-10-29)

- The website has a second box, Services you use (optional). Name them, comma separated, and the
  map ends with Your list against the map: which ones it confirms, which it found that you did
  not name, which it could not find, and which names it does not know. Before, only a
  `?claimed=` link could do this.

## 0.1.11 (2026-10-28)

- An SPF include or redirect whose target publishes no SPF record, or more than one, is a
  risk: receivers return an error when they reach it (RFC 7208, sections 4.5, 5.2 and 6.1).
  Before, the map said nothing. Proven on cognifit.com, which includes ses.amazonaws.com.

## 0.1.10 (2026-10-28)

- The website moved to [sendermap.dns-audit.com](https://sendermap.dns-audit.com).
- A CNAME into sites.hubspot.net is a HubSpot hosted page, so it is read as a website and no
  longer shows under Not matched to a service.
- Cheetah Digital (CheetahMail) is named where a sending subdomain delegates to cheetahmail.com's
  name servers, proven on em.disneyplus.com.
- Amazon SES no longer claims MX hosts under mail-manager-smtp.us-east-1.on.aws. Its proof,
  go.asana.com, stopped publishing that MX, and none of the 2,003 hunt domains publishes it, so the
  pattern waits in vendors_pending.json for a new one.

## 0.1.9 (2026-10-28)

- Google's dated DKIM names (20161025, 20210112, 20221208, 20230601, the keys google.com and
  gmail.com publish) are Google Workspace's backed only names: they credit Google only where the
  domain's MX, SPF or a delegation already shows Google, and a domain that shows Google asks them.
  A date is a name any service could pick, so they credit nobody by name alone.

## 0.1.8 (2026-10-28)

- The terminal, Markdown and web views read for someone who has never used Sendermap. The map
  opens with the question it answers ("Who handles email for glossier.com?") and the answer in
  plain words ("9 services handle email for glossier.com. 3 things need fixing."), in place of a
  boxed tally. Each section is named in plain words (Who handles your email, What to fix, Good to
  know, The proof, service by service, How this was checked) and opens with a line saying what it
  shows; the services section says what each status means, and the proof section says what each
  kind of record present does (MX, SPF, DKIM, bounce and tracking CNAMEs, tokens). Statuses read
  Receives your mail, Set up to send, Likely sends and Account only. Where reports go is said
  once, in the story. How this was checked starts with when and how many DNS lookups, and counts
  what was asked at each name in words ("110 possible DKIM key names, 25 service record names, 3
  web pages"). The JSON is unchanged.
- `tools/benchmark.py` maps a fixed list of 300 domains (`data/benchmark_domains.txt`) and
  reports how much of what they publish Sendermap names, with the unnamed evidence ranked by how
  many domains publish it. Runs are kept in `benchmark/runs/`; `--compare` shows what changed
  between two. The 0.1.7 baseline is in `benchmark/README.md`.
- Three inbound mail servers are named. Amazon SES receiving in eu-central-1
  (eu.wxpcollaboration.hp.com) and us-gov-west-1 (foundry.openai.com) join its other regions, and
  Discourse joins the catalog (Support and CRM): a hosted forum's MX is `discoursemail.com`, as at
  community.openai.com and community.f5.com. Each has a live proof dated 2026-10-25.
- Four fixes. An MX found through certificate logs shows its host, not the last date of the
  certificate ("MX for bounces 2027-01-01"). A certificate log cache whose date has no timezone
  is read as no cache and the logs are asked again, where the certificate log check crashed and
  its names were lost. The web checks refuse a homepage or MTA-STS
  host that resolves into the shared address space 100.64.0.0/10, where carrier NAT and some
  clouds' metadata services live. On a narrow terminal At a glance folds a long service name
  instead of dropping the marker and setup columns, and with `--evidence` the names asked at
  each name print under its count, not after the Not run lines.
- Two mailbox services join the catalog, from the 0.1.7 benchmark's work list: Yandex 360
  (`mx.yandex.net`, `_spf.yandex.net`, the `mail` selector) and VK WorkMail, formerly Mail.ru
  for business (`emx.mail.ru`, `_spf.mail.ru`, the `mailru` selector). Each pattern has a live
  proof dated 2026-10-25 and each setup cites the vendor's own docs. `mail` stays a generic name:
  it credits Yandex 360 only where the domain's SPF or MX already shows Yandex. Every map asks
  one more DKIM name (`mailru`), so the sweep is 110 names.
- Two more services from the same work list. Amazon WorkMail is named by an autodiscover CNAME
  into `awsapps.com`; its MX and SPF are Amazon SES hosts and stay unnamed, so it carries no
  setup. ResellerClub is named by `_spf.myorderbox.com`, which hosts and registrars publish so the
  reseller platform can send its notices as them: it sits in Commerce and apps, not Mailbox. VK
  WorkMail also matches `mxs.mail.ru` in MX and its `mailru-domain:` verification token.
- Two report receivers join the catalog: eDataSource (`emailanalyst.com`, whose report
  addresses take mail at eDataSource's MX hosts; twitter.com, linkedin.com and four more in the
  benchmark publish it) and CISA (`dmarc.cyber.dhs.gov`, the address BOD 18-01 requires of US
  federal domains).
- SPF ranges in Proofpoint's own networks, AS22843 and AS26211, are credited to Proofpoint.
  instagram.com, dropbox.com, oracle.com, ibm.com, stanford.edu and whatsapp.com publish them.
- A DKIM key CNAMEd into `outbound.protection.outlook.com` is Microsoft 365's. Microsoft's own
  domains (microsoft.com, live.com, msn.com, sharepoint.com) point `selector1` at the key
  Exchange Online Protection publishes there.
- A CNAME at a label such as `mail` or `email` into a web host or CDN (`ghs.googlehosted.com`,
  CloudFront, Akamai, Fastly) is a website and no longer listed under Not recognised. At a
  tracking label (`click`, `go`, `link` and the rest) it still is, since sending services serve
  click links through CDNs. The hosts are `rules.web_hosts` in the catalog.

## 0.1.7 (2026-10-25)

- The Markdown export follows the terminal layout. It opens with the domain, the count of services and of things to fix, and how the map was made, then the story a sentence a paragraph. At a glance gives one line per service, Fix these numbers the risks and warnings with Notes after them, Evidence, service by service gives each service a heading with one line per kind of record, and How this was checked comes last with what was asked, not checked and not run. The senders table is gone, so the export has no line a mail client wraps mid-row, and every record sits in a code span. 0.1.6's export still used the old section names (Needs attention, Senders, What was asked).
- The section names and their order live in one place, `render.view.SECTIONS`, which the text, web page and Markdown renderers all walk. A test renders every corpus domain all three ways and checks the same sections come out in the same order. The web page's Certificate transparency section is now Certificate logs, as the terminal already said.
- The `mcp` extra needs FastMCP 4.1.2 or later, which fixes GHSA-7xgj-8392-5q4r (authorization skipped on transformed components) and GHSA-vqqp-x5qm-5qp4 (OAuth client credentials not bound to an issuer). Sendermap's MCP server uses neither component authorization nor an OAuth client, so it was not exposed; the lock moves to 4.1.3.

## 0.1.6 (2026-10-25)

- The page links its stylesheet and script with the version as a query string (`/static/style.css?v=0.1.6`), so Cloudflare's cache of static files, kept for four hours, cannot serve the last release's stylesheet to this release's page. 0.1.5's page showed its new glance table unstyled until the cache expired.

## 0.1.5 (2026-10-25)

- The terminal view is laid out to be read top down. A panel gives the domain, how many services send as it and how many things need fixing. The story follows, then AT A GLANCE: one row per service with a marker, its category, a plain status (Receives mail, Set up to send, Likely, Account only) and its setup in a word or two, or what a weak tier rests on. FIX THESE numbers the risks and warnings, NOTES lists the rest, then EVIDENCE, SERVICE BY SERVICE. What was asked, not checked and not run share one dimmed block, HOW THIS WAS CHECKED, and the story's Not checked sentence is no longer said twice.
- The site's result page follows the same order. Under the domain, the service count and the count of things to fix in colour, and how the map was made on its own line. The story and ring map stay side by side; then an At a glance table (a dot, the name linking to its evidence, category, status badge, setup), Fix these as numbered cards, Notes as a plain list, Evidence, service by service, and one closed How this was checked block holding what was not checked and what was asked. On a phone each glance row stacks into a small card. The map legend and How it works use Receives mail and Set up to send.
- Findings that differ only in the name they are at are said once in every view: "SPF at glossier.com and receipts.glossier.com is managed through Valimail".
- A short DKIM key finding names the service each key belongs to: "mandrill (Mandrill) and s2 (SendGrid)".
- An MX host no pattern names is looked up by address. When every network that announces it is one service's own, it is credited to that service with the new evidence kind "mail server's address is in its network (MX)" (Configured), and it leaves Not recognised. At the domain itself, an MX at the address of a service that sends but does not receive mail is a warning: investorpass.com's MX, o1.sendgrid.investorpass.com, is SendGrid's reverse DNS name for 167.89.106.132 in AS11377. A shared cloud is never credited.
- Keys of mixed sizes give each its own size, "s1 2048 bit, s2 1024 bit", instead of "1024 and 2048 bit".

## 0.1.4 (2026-10-24)

- The site leads with the story and the ring map side by side, above Needs attention, so the findings sit above the fold. The story prints one sentence per paragraph, its Not checked sentence muted. From 900px up the map takes a fixed 340px column beside the story; below that it stacks under the story and grows to 560px.
- Every service name and sector label fits on the ring map. The rings stop inside the box to leave an outer band for names; each label sits outward along its own angle, at 10px (12px past 600px rendered), and a label that would collide is tried one line out, then one line up or down, before it is dropped. glossier.com shows 9 of 9 names and 4 of 4 sectors at 1280, 899 and 390px, where before it showed 3 and 1. The map draws after the result is shown and redraws on resize.
- The map centre is a plain hub at half its old size. The domain no longer prints in it, since it fit only sometimes and heads the page already.
- Services on the site are rows, not cards: name, category and where, tier badge, then the deciding record with the others under it, the setup clause and All records. Four columns from 900px up, two lines below. Each row keeps its `service-<slug>` id, so a tap on the map still lands on it.
- Not checked and What was asked say each reason once in all three views. Gaps of one question, kind, cap and outcome are one group listing the names together ("DKIM selectors at marketing, receipts and send.glossier.com: 82 of 109 not asked at each"), with the cap said last. What was asked leads with the lookups and names in all.
- certifi in `uv.lock` moves to 2026.10.23, past the emSign root CAs whose intermediate keys were compromised. It comes in through httpx; no code changes.

## 0.1.3 (2026-10-23)

- The terminal and Markdown views render one view model (`render/view.py`) and say each thing once: findings come first, each service shows one evidence line per kind ("DKIM keys: selector1, selector2 (both 2048 bit, by CNAME)") and its setup in one clause ("setup complete", or only what is missing), an item a finding names is said in the setup by its state alone, and What was asked gives counts. Full records and the names asked print with `--evidence`, the names in Markdown as a last section, Appendix: names asked. The Markdown senders table gains a Setup column, and its Setups section goes. Allbirds' Markdown view falls from 111 lines to 76.
- The site renders the same view as the command line. The page's HTML is rendered on the server from the one View (`render/html.py`), every string escaped there, and app.js keeps only the form, the stream, the ring map and the buttons, so the page holds no third copy of the rendering logic and no longer shows the old layout (services before findings, a setup line per record). Each service's records in full and the names asked sit inside details elements. The stream's `map` event now carries `{"map": ..., "html": ...}`, and `GET /api/map.html` returns the fragment with the same limits and cache as `/api/map`.
- The terminal view is easier to read. Each service is a block: its name and category, then one line per kind of record with the labels in a column, then its setup, coloured by whether it is complete. Wrapped lines keep their indent everywhere, so a long finding, gap or record no longer runs back to the left margin. The story prints one sentence per line.
- Short DKIM keys at one name are said once: "Six DKIM keys at goop.com are 1024-bit: selector1, s1, s2, smtpapi, mandrill and key1", not six findings with the same advice. The JSON still has one finding per key.
- Checks that are opt-in or turned off (crt.sh without `--ct`, `--no-web`, `--no-subdomains`) move out of Not checked into a short Not run section at the end, without the request they would have made. Not checked now holds only questions that were asked and got no usable answer. The story still names them.
- The absence for a zone with no DKIM selectors says it in one sentence: "_domainkey.bounce.allbirds.com does not exist, so the 27-name sweep was skipped; the 8 names its MX, SPF and delegations point to were asked as a check, and none exists".
- A subdomain that is a CNAME to the domain or to another sending subdomain is no longer mapped as a sending subdomain of its own. www.github.com, gist.github.com and shop.github.com are aliases of github.com and answer with its SPF and MX, so Microsoft 365 and Google Workspace showed at each with a missing DKIM key there: nine findings for setups no one made. An alias to a name outside the domain still counts, since its records are nowhere else in the map.
- A zone that answers no such name for `_domainkey.<domain>` while a key sits under it is now a note, not a gap. Every selector is still asked there, so nothing went unchecked, but the story read "one DKIM selector that could not be read". The note says what the DNS host does wrong: under RFC 8020 that answer covers every name below it. functionalmedicinecoaching.org, on Bluehost's nameservers, answers this way.
- A record that a likely service's setup lacks is a note, not a warning, and says to check the service still sends first. goop.com showed "Cloudflare Email Routing at goop.com has no SPF" as a warning from a DKIM key name alone, while its mail goes to Google.
- A domain that does not exist in DNS says so: a finding, "The domain does not exist in DNS", and a story that leads with it, instead of "No sending service shows in DNS" as for a real domain with no mail set up. The map stops there: one lookup, not about 210.
- A pasted value is refused unless it is a hostname: an IP address (`192.0.2.1` was mapped as a domain), a wildcard, characters a hostname cannot hold, a label of more than 63 characters or a numeric top-level domain now reads "not a domain" on the command line, the site and the MCP server alike, and a malformed name no longer raises an IDNA error.
- The MCP tool's text reply lists findings most severe first, with short keys at one name said once, as the other views do. It listed them in the order the sources raised them.
- 16 services added and 15 patterns for known ones, each with a live proof, from a run over 50 domains not mapped before (DTC brands, B2B software, universities, nonprofits, media). Marketing: Conversica, Maropost, Engaging Networks, ActionKit, Extole, Communicator, ClickDimensions, SPIRAL, FreshMail, Oracle Responsys. Transactional: SocketLabs (email-od.com). Business apps: Braintree, Tipalti, Impartner, and Wix's website host. Hosted SPF: DmarcDuty, read like Valimail. Known services: Qualtrics's qemailserver.com include and MX, Amazon SES's us-west-2 inbound, Postmark's bounce MX, Campaign Monitor's createsend.com include and inbound MX, Klaviyo's klaviyomail.com and Customer.io's customeriomail.com includes, GetResponse's _spf.getresponse.com, Freshdesk's fwdkim1 return path, Epsilon's epsl1.com, 250ok's report address under Validity Everest, Mailgun's report address and Stripe's custom email return path. Across the 50 domains, unknowns fall from 700 to 560.
- Intercom's and Atlassian's return path CNAMEs are read: `outbound.intercom` and `atlassian-bounces` join the labels every map asks. Klaviyo gains km1 and km2, IONOS s2-ionos, and Optimizely Campaign `mailing` as a backed only name, credited and asked only where SPF or MX already shows Optimizely.
- Listrak added (marketing): its `esp1.co` SPF include, bounce MX and tracking CNAME, and its network AS394396, each with a live proof. goop.com's bounce. and email. subdomains read as Listrak, not as seven unknowns.

## 0.1.2 (2026-10-15)

- 31 services added and 10 patterns for known ones, each with a live proof, from a run over 50 large domains (retail, software, universities, charities, news, government). Marketing: Oracle Eloqua, Epsilon, Adobe Campaign, Microsoft Dynamics 365 Customer Insights, Blackbaud Luminate Online, Salsa Labs, Alida, Netigate, Hivebrite. Security gateway: Trend Micro Email Security, with an MX setup from its docs. Support, alerts and business apps: Khoros, Everbridge, Greenhouse, Red Points, Trustpilot, Cvent, Kibo Commerce, Docebo, ADP, SAP SuccessFactors, Fundraise Up, Q4, Madgex, Clinch. SPF flattening: AutoSPF, read like EasyDMARC. DMARC reports: DMARCLY, Report URI, Netcraft, Inbox Monster, Validity Everest, SendForensics. Known services: Sailthru's aspmx.sailthru.com and MX, Campaign Monitor's createsend.com tracking, Mandrill's inbound MX, HubSpot's MX hosts, Amazon SES's eu-west-1 inbound and Mail Manager MX, Squarespace's squarespace-mail.com, and Oracle's spf_c.oraclecloud.com. Across the 50 domains, unknowns fall from 1,008 to 727.
- A service whose sending runs through another no longer reads as that other service. Greenhouse's, Netigate's, Trustpilot's and Blackbaud's SPF records list Mailgun, Mailjet, SendGrid or SparkPost addresses, and Sailthru's lists a Campaign Monitor range, so those were credited to the domain; with the outer service known, its record is its own, as for every named service. On asana.com, figma.com, stripe.com, spotify.com, bombas.com, utoronto.ca, everlane.com, washingtonpost.com and economist.com this removes a credit the domain's own DNS did not give.
- `tools/fill_corpus.py` adds, live, the answers a corpus case now asks for after a vendor change, without changing a recorded answer.

## 0.1.1 (2026-10-15)

- A sending subdomain the domain's own DNS servers fail to answer for (SERVFAIL, often a subdomain delegated to nameservers that no longer serve it) now says so, instead of reading as a lookup that failed here.
- HubSpot's and Mimecast's published ranges are read from the SPF records their customers include, not from the companies' own office mail records. Those records list other senders' ranges and run deeper than Sendermap reads, so every map with IP ranges in SPF carried two gaps about them, and some ranges were held as shared when only one service publishes them. A vendor block may name these hosts as `published_spf`.
- The story names a receiver's risks in one clause ("receives the domain's mail, is not in its SPF and does not sign it") and no longer repeats the missing DKIM key in the sentence after.
- A missing DKIM key reads "no key at google._domainkey, a name that does not exist", not "google no such name".
- Two services added, each pattern with a live proof: SiteGround (its automatic SPF under dnssmarthost.net, `_spf.mailspamprotection.com`, its antispam MX and outbound address) and ClickFunnels (`mailer.myclickfunnels.com`, its outbound address and its domain verification token).
- A zone with a wildcard no longer turns every label into a sending subdomain. shopify.com and gov.uk answer TXT at any name, so 30 subdomains each showed as sending, with a DKIM gap at each; a name no one would publish is now asked first, and a label that gives its answer is the wildcard.
- An SPF record that passes the limit of two lookups that find nothing (RFC 7208 section 4.6.4) for a vendor's address is a note about the record, not "SPF evaluation (an error)" under Not checked: the permerror is the record's own answer.
- Intercom's, Dotdigital's, Brevo's and UniSender's published ranges are read from the records their customers include. Their company domains include other services (Campaign Monitor, Statuspage, mail.ru), whose ranges read as theirs. Campaign Monitor gains cmail1.com and its own network, AS55819, so its ranges in a flattened record are named.
- Ten services added and eleven patterns for known ones, each with a live proof, from a run over 20 large domains: Cloudflare Email Security and Cisco Secure Email (security gateways, with setups from their docs), Oracle Email Delivery, NetSuite, Qualtrics, Recurly, Zuora, and DMARC Digests, MxToolbox and NCSC Mail Check for reports; Salesforce Marketing Cloud's cust-spf.exacttarget.com and reply MX, SparkPost's e.sparkpost.com, Mailchimp's spf1.mcsv.net, Atlassian Statuspage's stspg-customer.com, Cisco's network AS16417, and the MX hosts of Zendesk, Marketo and Amazon SES (its us-east-1 inbound and its custom MAIL FROM). On casper.com, Marketing Cloud's include no longer reads as Salesforce Account Engagement, whose own record lists the same ranges.
- The resolver is named as a reader says it: "the system resolver", "Google DNS over HTTPS".
- Each release is listed in the MCP registry as io.github.marmot7775/sendermap, by the publish workflow.

## 0.1.0 (2026-10-12)

- A map of the services that send or receive a domain's mail, each with a tier (In use, Configured, Likely, Account only) and the record behind every claim.
- SPF walked as a tree, crediting only authorizing links, with the lookup count receivers spend and loops found.
- SPF evaluated as receivers do (RFC 7208 `check_host`, held to the RFC 7208 test suite), asking hosted and flattened records about each vendor's own sending address.
- IP ranges in SPF named by the ranges services publish, then by the network that announces them, and grouped by network when nobody can be named.
- DKIM keys found by CNAME, by selector name and by the names a domain's SPF, MX or NS delegation backs, with key flags, fingerprints and shared keys.
- What was looked for and not found, with the DNS answers that show it, read by how the zone answers for a missing name.
- Sending subdomains found from a wordlist and certificate logs, each mapped on its own, including subdomains delegated to a service by NS.
- Bounce and tracking CNAMEs, verification tokens, DMARC and TLS report addresses, MTA-STS, the BIMI logo, the homepage's scripts and subprocessor page.
- Each vendor's documented setup checked item by item at every name it has claims at.
- A short story above the map, written by rules from the map alone.
- The services a client says they use held against the map: confirmed, unclaimed, unfound, unknown.
- Every gap named: each failed lookup and each cap says what was left unchecked.
- Vendor data in one file, every pattern with a live proof, rechecked weekly.
- A command line (text, Markdown, JSON, --output to a file) with exit codes for scripts and agents (0 mapped, 2 bad input, 3 the domain's own records unreadable), and a website that streams the map and keeps no record of the domains looked up.
- The JSON Schema of a map, `sendermap/1`, served by the site and returned by `sendermap.schema()`.
- Backed only selectors: `s1` and `s2` credit Klaviyo only where SPF, MX or an NS delegation already shows Klaviyo, and nobody otherwise, so the keys under a Klaviyo delegated subdomain are read.
- Each map names the resolver that answered it (`system`, `doh cloudflare` or `doh google`), in its JSON and every view, since two resolvers can disagree.
- Eight delegating email platforms: Emarsys, Mapp, Cordial, Dotdigital, Inxmail, UniSender, Sendsay and Optimizely Campaign, each pattern with a live proof.
- The server instructions and the skill say a map gives no advice about which service to use or whether a setup is good enough; a finding names a fault in a published record and the record change that clears it.
- An MCP server, `sendermap mcp` with the `mcp` extra: a map tool whose structured content is the `sendermap/1` JSON, in summary or full, and a vendor tool, with the schema and the vendor list as resources. The website mounts the same server at `/mcp` over streamable HTTP, under the API's limits per visitor and per target domain.
- An Agent Skill, `skills/sendermap/SKILL.md`, that tells an agent how to run a map, read it, and report it without going past the evidence.
- A listing for the MCP registry (`server.json`, `io.github.marmot7775/sendermap`) and an `llms.txt` on the site.
