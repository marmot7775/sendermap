"""Catalog calls from the 2026-11 bug sweep: GoDaddy's mailbox and marketing blocks split by
host, Amazon WorkMail told apart from Amazon SES on the hosts they share, IONOS's hosting
network kept as a cloud, and SendGrid's own s1 and s2 crediting SendGrid."""

import httpx
from conftest import CHECKED, Zone
from test_dkim import KEY_2048

from sendermap import catalog, map_domain
from sendermap.model import Kind

C = catalog.load()
MAILBOX, MARKETING = "GoDaddy Professional Email", "GoDaddy Websites + Marketing"


# ---------------------------------------------------------------- GoDaddy (#64)


def test_godaddys_mailbox_hosts_are_the_mailbox_and_its_bounce_hosts_are_marketing() -> None:
    # The documented Professional Email MX: smtp and mailstore1.secureserver.net.
    assert C.mx("smtp.secureserver.net") == MAILBOX
    assert C.mx("mailstore1.secureserver.net") == MAILBOX
    # GoDaddy's email marketing bounce hosts, under em.secureserver.net.
    assert C.mx("incoming-a.cloud.em.secureserver.net") == MARKETING
    assert C.label_cname("bounces", "x.em.secureserver.net") == (MARKETING, "return path")
    # Another secureserver.net host is not a mailbox this block has proof of.
    assert C.mx("relay.secureserver.net") is None


def test_godaddys_mailbox_proofs_are_a_customer_domain_not_the_marketing_records() -> None:
    raw = catalog.load().services[MAILBOX]
    assert raw["mx"] == ["smtp.secureserver.net", "mailstore1.secureserver.net"]
    proofs = {(p.field, p.value): p.proof for p in C.patterns if p.vendor == MAILBOX}
    for field, value in (
        ("mx", "smtp.secureserver.net"),
        ("mx", "mailstore1.secureserver.net"),
        ("spf_includes", "secureserver.net"),
    ):
        assert "godaddy.com" not in proofs[(field, value)].record, (field, value)


# ---------------------------------------------------------------- Amazon WorkMail (#65)

WORKMAIL_MX = "10 inbound-smtp.us-east-1.amazonaws.com"
AUTODISCOVER = "autodiscover.mail.us-east-1.awsapps.com"


async def mapped(zone: Zone, offline: httpx.AsyncClient) -> dict[str, list[Kind]]:
    result = await map_domain(
        "acme.test", checked_at=CHECKED, resolver=zone, http=offline, use_web=False
    )
    return {s.name: [c.kind for c in s.claims] for s in result.services}


async def test_workmails_autodiscover_moves_the_shared_mx_from_ses_to_workmail(
    offline: httpx.AsyncClient,
) -> None:
    zone = Zone().add("acme.test", "MX", WORKMAIL_MX)
    zone.cnames["autodiscover.acme.test"] = AUTODISCOVER
    services = await mapped(zone, offline)
    assert Kind.MX in services["Amazon WorkMail"]
    assert "Amazon SES" not in services


async def test_the_shared_mx_without_workmails_autodiscover_stays_amazon_ses(
    offline: httpx.AsyncClient,
) -> None:
    services = await mapped(Zone().add("acme.test", "MX", WORKMAIL_MX), offline)
    assert services["Amazon SES"] == [Kind.MX]
    assert "Amazon WorkMail" not in services


async def test_an_ses_host_workmail_does_not_use_stays_amazon_ses(
    offline: httpx.AsyncClient,
) -> None:
    # WorkMail runs in three regions; eu-central-1 is SES receiving only.
    zone = Zone().add("acme.test", "MX", "10 inbound-smtp.eu-central-1.amazonaws.com")
    zone.cnames["autodiscover.acme.test"] = AUTODISCOVER
    services = await mapped(zone, offline)
    assert services["Amazon SES"] == [Kind.MX]


def test_the_rule_names_workmails_regions_from_ses_and_aws_docs() -> None:
    (rule,) = C.received_through
    assert (rule.vendor, rule.through) == ("Amazon WorkMail", "Amazon SES")
    assert rule.mx == (
        "inbound-smtp.us-east-1.amazonaws.com",
        "inbound-smtp.us-west-2.amazonaws.com",
        "inbound-smtp.eu-west-1.amazonaws.com",
    )
    assert all(C.mx(host) == "Amazon SES" for host in rule.mx)
    assert rule.proof.record.startswith("https://docs.aws.amazon.com/workmail/")


# ---------------------------------------------------------------- IONOS (#66)


def test_ionos_hosting_network_is_a_cloud_and_credits_nobody() -> None:
    assert C.network("AS8560") is None
    assert C.clouds["AS8560"] == "IONOS"


# ---------------------------------------------------------------- SendGrid s1 and s2 (#67)


def test_s1_and_s2_credit_sendgrid_or_klaviyo_whichever_the_domain_shows() -> None:
    for name in ("s1", "s2"):
        assert C.dkim_key(name, (), backed="SendGrid") == "SendGrid"
        assert C.dkim_key(name, (), backed="Klaviyo") == "Klaviyo"
        assert C.dkim_key(name, (), backed="Mailgun") is None
        assert C.dkim_key(name, (), backed=None) is None
    assert {"s1", "s2"} <= C.backs("SendGrid")
    assert {"s1", "s2"} <= C.backs("Klaviyo")


async def test_a_txt_key_at_s1_on_a_sendgrid_domain_is_sendgrids(
    offline: httpx.AsyncClient,
) -> None:
    zone = (
        Zone()
        .add("acme.test", "TXT", "v=spf1 include:sendgrid.net -all")
        .add("s1._domainkey.acme.test", "TXT", KEY_2048)
    )
    services = await mapped(zone, offline)
    assert Kind.DKIM_NAME in services["SendGrid"]
