"""Bugs found in the 2026-11 sweep, each pinned by the smallest case that showed it."""

import importlib
import re
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
from conftest import Zone, context

from sendermap import cli, map_domain
from sendermap.model import Observed, SenderMap, Severity
from sendermap.sources import reports, spf

OFFLINE = ["--no-web", "--no-subdomains"]


async def titles(zone: Zone) -> list[str]:
    observed, _ = await spf.collect(context(zone), "example.com")
    return [f.title for f in observed.findings]


# ---------------------------------------------------------------- SPF


@pytest.mark.parametrize("record", ["v=spf1 all", "v=spf1 +all", "v=spf1 a +all"])
async def test_all_without_a_qualifier_is_plus_all(record: str) -> None:
    # RFC 7208 section 4.6.2: a term with no qualifier is "+", so "all" passes every server.
    zone = Zone().add("example.com", "TXT", record)
    assert "SPF at example.com authorizes every server" in await titles(zone)


@pytest.mark.parametrize(
    "record", ["v=spf1 -all", "v=spf1 ~all", "v=spf1 ?all", "v=spf1 -all +all"]
)
async def test_a_qualified_all_other_than_plus_is_not_flagged(record: str) -> None:
    zone = Zone().add("example.com", "TXT", record)
    assert "SPF at example.com authorizes every server" not in await titles(zone)


# ---------------------------------------------------------------- DMARC reports

AUTHORIZED = "example.com._report._dmarc.r.example.net"  # r.example.net takes the reports


async def report_hosts(zone: Zone) -> list[str]:
    observed = await reports.collect(context(zone))
    return [u.value for u in observed.unknowns] + [c.service for c in observed.claims]


async def test_two_dmarc_records_are_no_dmarc_record() -> None:
    # RFC 9989 section 4.10 (and RFC 7489 section 6.6.3): more than one record and a receiver
    # applies none of them, so neither sends it a report.
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:a@one.example.net")
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:a@two.example.net")
    )
    assert await report_hosts(zone) == []
    observed = await reports.collect(context(zone))
    (finding,) = observed.findings
    assert finding.severity is Severity.RISK
    assert finding.title == "_dmarc.example.com publishes 2 DMARC records"


async def test_two_tls_rpt_records_are_no_policy() -> None:
    zone = (
        Zone()
        .add("_smtp._tls.example.com", "TXT", "v=TLSRPTv1; rua=mailto:a@one.example.net")
        .add("_smtp._tls.example.com", "TXT", "v=TLSRPTv1; rua=mailto:a@two.example.net")
    )
    assert await report_hosts(zone) == []
    (finding,) = (await reports.collect(context(zone))).findings
    assert finding.title == "_smtp._tls.example.com publishes 2 TLS-RPT records"


@pytest.mark.parametrize("version", ["v=DMARC10", "v=DMARC1x", "v=DMARC2"])
async def test_only_version_dmarc1_is_a_dmarc_record(version: str) -> None:
    zone = Zone().add("_dmarc.example.com", "TXT", f"{version}; p=none; rua=mailto:a@r.example.net")
    assert await report_hosts(zone) == []


async def test_a_dmarc_record_with_spaces_around_the_version_still_reads() -> None:
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", "v = DMARC1 ; p=none; rua=mailto:a@r.example.net")
        .add(AUTHORIZED, "TXT", "v=DMARC1;")
    )
    assert await report_hosts(zone) == ["r.example.net"]


async def test_a_non_dmarc_txt_beside_one_dmarc_record_is_not_a_second_record() -> None:
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", "some note")
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:a@r.example.net")
        .add(AUTHORIZED, "TXT", "v=DMARC1;")
    )
    assert await report_hosts(zone) == ["r.example.net"]


# ---------------------------------------------------------------- the command line


def test_a_claimed_file_that_is_not_text_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "SystemResolver", Zone)
    claimed = tmp_path / "claimed.bin"
    claimed.write_bytes(b"\xff\xfe\x00Mailchimp")
    assert cli.main(["example.test", "--claimed-file", str(claimed), *OFFLINE]) == cli.BAD_INPUT
    assert "cannot read" in capsys.readouterr().err


# ---------------------------------------------------------------- the website


@pytest.fixture
def dead_resolver_site(monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    """The website with every lookup of down.test failing, and its state emptied around the test."""
    pytest.importorskip("fastapi")
    site = importlib.import_module("sendermap.web.app")
    dead = Zone(failing={"down.test"})

    async def build(domain: str, **kwargs: Any) -> SenderMap:
        kwargs.pop("http", None)
        return await map_domain(
            domain, resolver=dead, use_web=False, use_subdomains=False, **kwargs
        )

    monkeypatch.setattr(site, "map_domain", build)
    for held in (site.state.cache, site.state.running, site.state.seen, site.state.built):
        held.clear()
    yield site
    for held in (site.state.cache, site.state.running, site.state.seen, site.state.built):
        held.clear()


async def test_a_map_of_unreadable_records_is_an_error_and_is_not_kept(
    dead_resolver_site: ModuleType,
) -> None:
    # The command line exits 3 and the MCP tool errors when the domain's own records could not
    # be read. The API answers the same way, and does not cache what a resolver outage gave.
    site = dead_resolver_site
    transport = httpx.ASGITransport(app=site.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://site.test") as client:
        for path in ("/api/map", "/api/map.md", "/api/map.html"):
            reply = await client.get(path, params={"d": "down.test"})
            assert reply.status_code == 503, path
            assert "could not be read" in reply.json()["detail"]
    assert site.state.cache == {}


# ---------------------------------------------------------------- published ranges


async def test_a_range_after_all_in_a_services_record_is_not_published() -> None:
    # Receivers stop at the first "all" (RFC 7208, section 4.6), so a term after it publishes
    # nothing the service's customers can send from.
    from sendermap.sources import networks  # noqa: PLC0415

    zone = Zone().add("sendgrid.net", "TXT", "v=spf1 ip4:192.0.2.0/24 -all ip4:198.51.100.0/24")
    published, _ = await networks.published_ranges(context(zone))
    held = {str(n) for n in published}
    assert "192.0.2.0/24" in held
    assert "198.51.100.0/24" not in held


# ---------------------------------------------------------------- docs


def test_the_readme_carries_no_release_number() -> None:
    # The version lives in the git tag and server.json; a copy in the README went stale.
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    assert not re.search(r"early release \(\d", readme)


def test_the_readme_and_the_page_say_what_makes_a_service_likely() -> None:
    root = Path(__file__).parent.parent
    for text in (
        (root / "README.md").read_text(encoding="utf-8"),
        (root / "sendermap/web/static/index.html").read_text(encoding="utf-8"),
    ):
        flat = " ".join(text.split())
        assert "subprocessor listing" in flat


async def test_the_stream_says_why_a_map_was_refused(dead_resolver_site: ModuleType) -> None:
    # /api/map answers a busy domain with its reason (429); the stream said only "could not be
    # built", and said nothing of an unreadable domain either.
    site = dead_resolver_site
    transport = httpx.ASGITransport(app=site.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://site.test") as client:
        down = await client.get("/api/map/stream", params={"d": "down.test"})
        assert "could not be read" in down.text
        site.state.built["busy.test"] = [time.monotonic()] * site.DOMAIN_BUILDS_PER_MINUTE
        busy = await client.get("/api/map/stream", params={"d": "busy.test"})
        assert "mapped too often" in busy.text


# ---------------------------------------------------------------- 2026-12 sweep


@pytest.mark.parametrize("version", ["v=dmarc1", "v=Dmarc1", "V=dmarc1"])
async def test_the_dmarc_version_value_is_case_sensitive(version: str) -> None:
    # RFC 9989 section 4.7: "The tag value is case sensitive, and the only possible value is
    # DMARC1"; any other value and the whole record is ignored, so no report is sent.
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", f"{version}; p=none; rua=mailto:a@r.example.net")
        .add(AUTHORIZED, "TXT", "v=DMARC1;")
    )
    assert await report_hosts(zone) == []
    (finding,) = (await reports.collect(context(zone))).findings
    assert finding.title == "_dmarc.example.com publishes a DMARC record receivers ignore"


async def test_the_dmarc_version_tag_name_is_not_case_sensitive() -> None:
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", "V=DMARC1; p=none; rua=mailto:a@r.example.net")
        .add(AUTHORIZED, "TXT", "v=DMARC1;")
    )
    assert await report_hosts(zone) == ["r.example.net"]


async def test_a_lowercase_authorization_record_authorizes_nothing() -> None:
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:a@r.example.net")
        .add(AUTHORIZED, "TXT", "v=dmarc1;")
    )
    assert await report_hosts(zone) == []


@pytest.mark.parametrize("version", ["v=tlsrptv1", "V=TLSRPTv1", "v = TLSRPTv1"])
async def test_the_tls_rpt_version_is_exact(version: str) -> None:
    # RFC 8460 section 3: tlsrpt-version = %s"v=TLSRPTv1", case sensitive, no spaces.
    zone = Zone().add("_smtp._tls.example.com", "TXT", f"{version}; rua=mailto:a@r.example.net")
    assert await report_hosts(zone) == []
    (finding,) = (await reports.collect(context(zone))).findings
    assert finding.title == "_smtp._tls.example.com publishes a TLS-RPT record receivers ignore"


async def test_a_null_mx_beside_other_mx_records_is_not_no_mail() -> None:
    # RFC 7505 section 3: a domain with a null MX publishes no other MX. With others beside it,
    # the domain does take mail, so "accepts no mail" contradicts the receiving service it shows.
    from sendermap.sources import mx  # noqa: PLC0415

    zone = Zone().add("example.com", "MX", "0 .", "10 aspmx.l.google.com")
    observed = await mx.collect(context(zone), "example.com")
    titles = [f.title for f in observed.findings]
    assert mx.NULL_MX not in titles
    assert titles == ["The domain publishes a null MX beside other MX records"]
    assert [c.service for c in observed.claims] == ["Google Workspace"]


async def test_report_hosts_that_share_only_a_public_suffix_are_separate_domains() -> None:
    # example.co.uk and vendor.co.uk end in the same two labels, but co.uk is a public suffix,
    # so they are two organizational domains and the address needs authorizing (RFC 9990
    # section 4). Without it receivers send nothing, so it is not "may not be authorized".
    zone = Zone().add("_dmarc.example.co.uk", "TXT", "v=DMARC1; p=none; rua=mailto:a@vendor.co.uk")
    observed = await reports.collect(context(zone, "example.co.uk"))
    assert [f.title for f in observed.findings] == [
        "DMARC reports for example.co.uk to vendor.co.uk are not authorized"
    ]
    assert observed.unknowns == () and observed.claims == ()


async def test_a_report_address_at_a_public_suffix_is_not_the_domains_own() -> None:
    zone = Zone().add("_dmarc.example.co.uk", "TXT", "v=DMARC1; p=none; rua=mailto:a@co.uk")
    observed = await reports.collect(context(zone, "example.co.uk"))
    assert [f.title for f in observed.findings] == [
        "DMARC reports for example.co.uk to co.uk are not authorized"
    ]


async def test_a_report_host_in_the_same_registered_domain_still_may_share_it() -> None:
    zone = Zone().add(
        "_dmarc.mail.example.co.uk", "TXT", "v=DMARC1; p=none; rua=mailto:a@r.example.co.uk"
    )
    observed = await reports.collect(context(zone, "mail.example.co.uk"))
    assert [f.title for f in observed.findings] == [
        "DMARC reports for mail.example.co.uk to r.example.co.uk may not be authorized"
    ]


# ---------------------------------------------------------------- the catalog


def test_omnivery_is_one_vendor_whichever_record_names_it() -> None:
    # Omnivery and Mailkit are one service, and the catalog had it twice: a subprocessor page
    # naming Omnivery and an SPF include of mailkit.eu gave two services for one.
    from sendermap import catalog  # noqa: PLC0415

    loaded = catalog.load()
    assert loaded.subprocessor_names["Omnivery"] == loaded.spf("mailkit.eu") == "Omnivery/Mailkit"
    assert "Omnivery" not in loaded.services
    assert loaded.named("Omnivery") == loaded.named("Mailkit") == "Omnivery/Mailkit"


# ---------------------------------------------------------------- DKIM


@pytest.mark.parametrize("value", ["v=DMARC1; p=none", "v=DKIM2; k=rsa; p=MIIBIjANBg"])
async def test_a_record_whose_version_is_not_dkim1_is_not_a_key(value: str) -> None:
    # RFC 6376 section 3.6.1: a key record that begins with v= of any value but DKIM1 is
    # discarded. A DMARC record at a selector has a p= tag, and was credited as a key.
    from sendermap.sources import dkim  # noqa: PLC0415

    zone = Zone().add("mandrill._domainkey.example.com", "TXT", value)
    observed = await dkim.collect(context(zone), "example.com", ["mandrill"], {})
    assert observed.claims == () and observed.unknowns == () and observed.keys == ()
    assert [f.title for f in observed.findings] == [
        "The mandrill DKIM record at example.com is not a DKIM1 record"
    ]


async def test_a_dmarc_wildcard_under_domainkey_is_not_a_wildcard_key() -> None:
    from sendermap.sources import dkim  # noqa: PLC0415

    zone = Zone().add("*._domainkey.example.com", "TXT", "v=DMARC1; p=reject")
    observed = await dkim.collect(context(zone), "example.com", ["mandrill"], {})
    assert "Every name under _domainkey.example.com answers with a key" not in [
        f.title for f in observed.findings
    ]


@pytest.mark.parametrize(
    ("record", "below"),
    [
        ("v=spf1 include:_spf.example.com -all", "v=spf1 +all"),
        ("v=spf1 redirect=_spf.example.com", "v=spf1 all"),
        ("v=spf1 mx include:_spf.example.com ~all", "v=spf1 ip4:192.0.2.1 +all"),
    ],
)
async def test_plus_all_in_the_domains_own_include_or_redirect_authorizes_every_server(
    record: str, below: str
) -> None:
    # RFC 7208 sections 5.2 and 6.1: an include whose record passes every address matches
    # every address, and a redirect takes the target's result, so +all one level down opens
    # the domain as surely as +all in its own record.
    zone = Zone().add("example.com", "TXT", record).add("_spf.example.com", "TXT", below)
    assert "SPF at example.com authorizes every server" in await titles(zone)


async def test_minus_all_in_an_include_is_not_flagged() -> None:
    zone = (
        Zone()
        .add("example.com", "TXT", "v=spf1 include:_spf.example.com -all")
        .add("_spf.example.com", "TXT", "v=spf1 ip4:192.0.2.1 -all")
    )
    assert not [t for t in await titles(zone) if "authorizes every" in t]


# ---------------------------------------------------------------- input


@pytest.mark.parametrize(
    "text", ["example.com?utm=1", "https://example.com?x=1", "example.com#top", "example.com/?a"]
)
def test_a_url_with_a_query_or_fragment_and_no_path_is_its_host(text: str) -> None:
    # The --help says a URL works too; one with ? or # straight after the host was refused.
    from sendermap.engine import clean_domain  # noqa: PLC0415

    assert clean_domain(text) == "example.com"


async def test_the_api_and_the_mcp_tool_say_why_a_public_suffix_is_refused() -> None:
    # The command line says co.uk is a public suffix; the site and the MCP tool said only that
    # it does not look like a domain.
    pytest.importorskip("fastapi")
    fastmcp = pytest.importorskip("fastmcp")
    site = importlib.import_module("sendermap.web.app")
    from sendermap import mcp_server  # noqa: PLC0415

    transport = httpx.ASGITransport(app=site.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://site.test") as client:
        reply = await client.get("/api/map", params={"d": "co.uk"})
    assert reply.status_code == 422
    assert "public suffix" in reply.json()["detail"]

    async def never(*_: Any) -> SenderMap:
        raise AssertionError("no map is built for a public suffix")

    async with fastmcp.Client(mcp_server.create(never)) as client:
        with pytest.raises(fastmcp.exceptions.ToolError, match="public suffix"):
            await client.call_tool("sendermap_map", {"domain": "co.uk"})


def test_llms_txt_says_how_the_stream_ends_and_what_each_error_status_means() -> None:
    # The stream can end with a failed event instead of a map, and the API answers 422, 429
    # and 503; llms.txt said only that the stream ends with one map event.
    text = (Path(__file__).parent.parent / "sendermap/web/static/llms.txt").read_text()
    assert "`failed`" in text
    for status in ("422", "429", "503"):
        assert status in text


@pytest.mark.parametrize("version", ["v=stsv1", "V=STSv1", "v=STSv10"])
async def test_an_mta_sts_record_is_v_stsv1_exactly(version: str) -> None:
    # RFC 8461 section 3.1: sts-version = %s"v=STSv1", case sensitive. A sender that finds no
    # such record fetches no policy, so neither does the map, and nothing is credited from it.
    from sendermap.sources import mta_sts  # noqa: PLC0415

    def refuse(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"fetched {request.url}")

    zone = (
        Zone().add("_mta-sts.example.com", "TXT", f"{version}; id=1").public("mta-sts.example.com")
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as http:
        assert await mta_sts.collect(replace(context(zone), http=http)) == Observed()


# ---------------------------------------------------------------- wording


@pytest.mark.parametrize("record", ["dkim", "spf"])
def test_a_missing_record_does_not_promise_that_dmarc_passes(record: str) -> None:
    # "Mail it sends fails SPF, so it passes DMARC on DKIM alone" read as a pass, though with
    # no aligned DKIM signature either, DMARC fails. One path is left, not a pass.
    from sendermap import setup  # noqa: PLC0415
    from sendermap.model import Need, SetupItem, State  # noqa: PLC0415

    item = SetupItem(record, Need.REQUIRED, State.MISSING, detail="nothing there")
    finding = setup._receiver("Google Workspace", "example.com", item)
    assert "passes DMARC" not in finding.detail
    assert "can pass DMARC only through" in finding.detail
    default = setup._default_selector("X", "example.com", item, in_mx=False, likely=False)
    assert "passes DMARC" not in default.detail
