"""The whole map, end to end, on a fake domain."""

import asyncio
from dataclasses import replace
from datetime import datetime

import httpx
import pytest
from conftest import CHECKED, Zone

from sendermap import catalog, engine, map_domain
from sendermap.engine import clean_domain
from sendermap.model import Role, SenderMap, Tier

KEY = "v=DKIM1; k=rsa; p=" + "A" * 392


def reverse_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    """Load the selector rules in reverse, so a rule moves up only if a hint moves it."""
    loaded = catalog.load()
    flipped = replace(loaded, rules=tuple(reversed(loaded.rules)))
    monkeypatch.setattr(catalog, "load", lambda: flipped)


def acme() -> Zone:
    return (
        Zone()
        .add("acme.test", "MX", "1 aspmx.l.google.com")
        .add(
            "acme.test",
            "TXT",
            "v=spf1 include:_spf.google.com include:servers.mcsv.net ~all",
            "MS=ms12345678",
        )
        .add("_dmarc.acme.test", "TXT", "v=DMARC1; p=reject; rua=mailto:x@rua.agari.com")
        .add("acme.test._report._dmarc.rua.agari.com", "TXT", "v=DMARC1;")
        .add("google._domainkey.acme.test", "TXT", KEY)
        .alias("k2._domainkey.acme.test", "dkim2.mcsv.net")
        .add("dkim2.mcsv.net", "TXT", KEY)
        .alias("bounce.acme.test", "sparkpostmail.com")
        .add("email.acme.test", "TXT", "v=spf1 include:mailgun.org ~all")
        .add("email.acme.test", "MX", "10 mxa.mailgun.org")
    )


async def acme_map(http: httpx.AsyncClient) -> SenderMap:
    return await map_domain(
        "acme.test", checked_at=CHECKED, resolver=acme(), http=http, use_web=False
    )


async def test_the_map_ranks_every_service_by_its_strongest_evidence(
    offline: httpx.AsyncClient,
) -> None:
    result = await acme_map(offline)
    tiers = {s.name: s.tier for s in result.senders}
    assert tiers == {
        "Google Workspace": Tier.IN_USE,
        "Mailchimp": Tier.CONFIGURED,
        "SparkPost": Tier.CONFIGURED,
        "Mailgun": Tier.CONFIGURED,
        "Microsoft 365": Tier.ACCOUNT_ONLY,
    }
    assert [s.name for s in result.reporting] == ["Agari"]
    assert result.reporting[0].role is Role.REPORTING
    assert "email.acme.test" in result.subdomains_checked
    mailgun = next(s for s in result.senders if s.name == "Mailgun")
    assert mailgun.subdomains == ("email.acme.test",)


async def test_the_order_is_strongest_tier_first_and_reporting_last(
    offline: httpx.AsyncClient,
) -> None:
    result = await acme_map(offline)
    ranks = [s.tier.rank for s in result.senders if s.tier]
    assert len(ranks) == len(result.senders)
    assert ranks == sorted(ranks)
    assert result.services[-1].role is Role.REPORTING


async def test_the_result_serialises(offline: httpx.AsyncClient) -> None:
    result = await acme_map(offline)
    data = result.to_dict()
    assert data["schema"] == "sendermap/1" and data["domain"] == "acme.test"
    assert data["run"]["checked_at"] == "2026-10-09T12:00:00+00:00"
    assert data["run"]["lookups"] == result.run.lookups > 0


async def test_a_map_is_dated_by_its_caller_in_a_known_timezone(offline: httpx.AsyncClient) -> None:
    with pytest.raises(ValueError, match="timezone"):
        await map_domain("acme.test", checked_at=datetime(2026, 10, 9), resolver=acme())


async def test_mx_and_spf_hints_put_google_and_microsoft_selectors_first(
    offline: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reversed, so Google and Microsoft start last and only their hints can move them up.
    reverse_rules(monkeypatch)
    zone = (
        Zone()
        .add("hinted.test", "MX", "1 smtp.google.com")
        .add("hinted.test", "TXT", "v=spf1 include:_spf.hinted.test ~all")
        .add("_spf.hinted.test", "TXT", "v=spf1 include:spf.protection.outlook.com ~all")
        .selectors_exist("hinted.test")
    )
    await map_domain("hinted.test", checked_at=CHECKED, resolver=zone, http=offline, use_web=False)
    probed = [
        name.removesuffix("._domainkey.hinted.test")
        for name, rtype in zone.asked
        if rtype == "TXT" and name.endswith("._domainkey.hinted.test")
    ][1:]  # the first is the wildcard canary
    assert set(probed[:5]) == {"gapps", "google", "googlemail", "selector1", "selector2"}
    # The full sweep and the names Google's MX backs, each name once.
    cat = catalog.load()
    expected = set(cat.probe_selectors) | cat.backs("Google Workspace")
    assert len(probed) == len(set(probed)) == len(expected)


@pytest.mark.parametrize(
    ("pasted", "domain"),
    [
        ("Example.COM.", "example.com"),
        ("https://www.example.com/pricing?x=1", "example.com"),
        ("neil@example.com", "example.com"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("EXAMPLE.COM:443", "example.com"),
        ("http://user:pw@host.example.com/", "host.example.com"),
        ("example.xn--p1ai", "example.xn--p1ai"),
        # IDNA 2008 with UTS 46, non-transitional, as browsers and registries encode names:
        # IDNA 2003 maps these to fass.de, xn--nxasmq6b.com and xn--11b2ezc.com.
        ("faß.de", "xn--fa-hia.de"),
        ("FAß.DE", "xn--fa-hia.de"),
        ("βόλος.com", "xn--nxasmm1c.com"),
        ("क्\u200dष.com", "xn--11b2ezcw70k.com"),
        # The same in both.
        ("i❤.ws", "xn--i-7iq.ws"),
        ("example\u3002com", "example.com"),
        ("ab--cd.com", "ab--cd.com"),
    ],
)
def test_a_domain_is_accepted_however_it_is_pasted(pasted: str, domain: str) -> None:
    assert clean_domain(pasted) == domain


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "localhost",
        "not a domain",
        "192.0.2.1",
        "http://192.0.2.1/",
        "*.example.com",
        "exa!mple.com",
        "-bad.example.com",
        "a..b.com",
        "x" * 64 + ".com",
        "example.123",
        "a\u200db.com",  # a joiner where IDNA 2008 allows none; IDNA 2003 dropped it: ab.com
    ],
)
def test_nonsense_is_refused(bad: str) -> None:
    with pytest.raises(ValueError):
        clean_domain(bad)


async def test_a_subdomain_whose_mx_is_google_probes_google_before_any_other_rule(
    offline: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reversed, so Google starts last and only the subdomain's own MX can move it up.
    reverse_rules(monkeypatch)
    zone = (
        Zone()
        .add("mail.subhint.test", "MX", "1 smtp.google.com")
        .add("mail.subhint.test", "TXT", "v=spf1 include:hubspotemail.net ~all")
        .selectors_exist("mail.subhint.test")
    )
    await map_domain("subhint.test", checked_at=CHECKED, resolver=zone, http=offline, use_web=False)
    probed = [
        name.removesuffix("._domainkey.mail.subhint.test")
        for name, rtype in zone.asked
        if rtype == "TXT" and name.endswith("._domainkey.mail.subhint.test")
    ][1:]  # the first is the wildcard canary
    assert set(probed[:3]) == {"gapps", "google", "googlemail"}
    # The budget, then the names the MX and the HubSpot include back that the budget left out.
    google = catalog.load().backs("Google Workspace") - {"gapps", "google", "googlemail"}
    assert set(probed[engine.SUBDOMAIN_PROBES :]) == {"hs1", "hs2"} | google


async def test_every_piece_of_evidence_carries_the_runs_date(offline: httpx.AsyncClient) -> None:
    result = await acme_map(offline)
    evidence = [c.evidence for s in result.services for c in s.claims]
    evidence += [e for f in result.findings for e in f.evidence]
    assert evidence and {e.checked_at for e in evidence} == {result.run.checked_at}


@pytest.mark.parametrize(
    "suffix", ["co.uk", "gov.uk", "com.au", "https://co.uk/", "foo.ck", "kobe.jp"]
)
def test_a_public_suffix_is_refused_since_its_names_belong_to_different_owners(suffix: str) -> None:
    with pytest.raises(ValueError, match=r"not a domain: .* is a public suffix"):
        clean_domain(suffix)


@pytest.mark.parametrize("domain", ["example.co.uk", "city.kobe.jp", "github.io", "example.test"])
def test_a_name_under_a_public_suffix_or_a_hosts_own_suffix_is_mapped(domain: str) -> None:
    assert clean_domain(domain) == domain


class _SlowNetworks:
    """A zone whose Team Cymru answers wait until a sending subdomain has been asked for a
    DKIM key."""

    name = "fake zone"

    def __init__(self, zone: Zone) -> None:
        self.zone, self.subdomain_reached = zone, asyncio.Event()

    async def query(self, name: str, rtype: str):  # type: ignore[no-untyped-def]
        if "._domainkey.mail." in name:
            self.subdomain_reached.set()
        if name.endswith("asn.cymru.com"):
            await self.subdomain_reached.wait()
        return await self.zone.query(name, rtype)


async def test_the_subdomains_do_not_wait_for_the_network_owners(
    offline: httpx.AsyncClient,
) -> None:
    zone = (
        Zone()
        .add("acme.test", "MX", "1 mx.acme.test")
        .add("acme.test", "TXT", "v=spf1 ip4:203.0.113.0/24 -all")
        .add("mail.acme.test", "TXT", "v=spf1 -all")
        .selectors_exist("mail.acme.test")
    )
    making = map_domain("acme.test", checked_at=CHECKED, resolver=_SlowNetworks(zone), http=offline)
    result = await asyncio.wait_for(making, timeout=5)
    assert result.subdomains_checked == ("mail.acme.test",)
