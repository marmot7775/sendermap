"""Rule 5: the names a subprocessor page is read for are data in vendors.json, each with a proof,
not a length rule in code."""

import copy
import json
from dataclasses import replace
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

import httpx
from conftest import Zone, context

from sendermap import catalog, suffixes
from sendermap.model import Kind
from sendermap.sources import web

SHIPPED = json.loads(resources.files("sendermap").joinpath("data/vendors.json").read_text())
PROOF = {"domain": "sendgrid.com", "record": "https://sendgrid.com/", "date": "2026-10-09"}


async def named_on(page: str, loaded: catalog.Catalog | None = None) -> dict[str, str]:
    """{service: the evidence value} for each service the subprocessor page names."""
    pages = {
        "https://example.com/": '<a href="/legal/subprocessors">Subprocessors</a>',
        "https://example.com/legal/subprocessors": page,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=pages.get(str(request.url), ""), headers={"content-type": "text/html"}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        ctx = replace(
            context(Zone().public("example.com")), http=http, catalog=loaded or catalog.load()
        )
        observed = await web.collect(ctx)
    return {c.service: c.evidence.value for c in observed.claims if c.kind is Kind.SUBPROCESSOR}


async def test_a_service_is_named_by_the_names_its_block_lists() -> None:
    raw = copy.deepcopy(SHIPPED)
    raw["vendors"]["SendGrid"]["subprocessor_names"].append(
        {"value": "Twilio SendGrid", "proof": PROOF}
    )
    assert await named_on("<td>Twilio SendGrid</td>", catalog.build(raw)) == {
        "SendGrid": "names Twilio SendGrid"
    }


async def test_a_service_with_no_listed_name_is_never_named() -> None:
    # Kit and Wix are ordinary words, a DMARC reporter does not send, and Mailjet's name has no
    # proof yet: none of them lists a subprocessor name.
    page = "<td>Kit</td><td>Wix</td><td>Valimail</td><td>Mailjet</td><td>Zendesk</td>"
    assert await named_on(page) == {"Zendesk": "names Zendesk"}
    loaded = catalog.load()
    assert not {"Kit", "Wix", "Valimail", "Mailjet"} & set(loaded.subprocessor_names)


def test_every_listed_name_belongs_to_a_sending_service() -> None:
    loaded = catalog.load()
    assert loaded.subprocessor_names
    for name, service in loaded.subprocessor_names.items():
        assert loaded.category(service) != "DMARC reporting", name


# A subprocessor-name proof is a page that lists subprocessors: a page with a path, on another
# company's domain than the vendor's own. A homepage cannot be such a list. These still cite a
# homepage and wait for a listing page to be found and read; the list only shrinks.
AWAITING_A_LISTING_PAGE = {
    "ActiveCampaign",
    "Amazon SES",
    "Attentive",
    "AWeber",
    "Barracuda",
    "Braze",
    "Brevo",
    "Calendly",
    "Campaign Monitor",
    "Constant Contact",
    "DuoCircle",
    "Elastic Email",
    "Everlytic",
    "Fastmail",
    "Firebase",
    "Freshdesk",
    "GetResponse",
    "Google Workspace",
    "Gorgias",
    "IONOS",
    "Iterable",
    "Klaviyo",
    "MailerLite",
    "Mandrill",
    "Microsoft 365",
    "Mimecast",
    "Omnisend",
    "Omnivery/Mailkit",
    "Pipedrive",
    "Proofpoint",
    "Proton Mail",
    "Resend",
    "Sailthru",
    "Salesforce Account Engagement",
    "Shopify",
    "SparkPost",
    "Square",
    "Squarespace",
    "Zoho Campaigns",
    "Zoho Mail",
}
_OWN_FIELDS = (
    "spf_includes",
    "mx",
    "dkim_cname",
    "return_path",
    "tracking",
    "delegation_ns",
    "website",
)


def _own_domains(raw: dict[str, Any]) -> set[str]:
    """The registered domains a vendor's own patterns and documentation pages sit on."""
    hosts = [e["value"] for f in _OWN_FIELDS for e in raw.get(f, ())]
    hosts += [e["target"] for e in raw.get("other_cname", ())]
    hosts += [urlsplit(s["proof"]["record"]).hostname or "" for s in raw.get("setup", ())]
    return {r for h in hosts if (r := suffixes.registered(h.lower()))}


def _a_listing_page(raw: dict[str, Any]) -> bool:
    own = _own_domains(raw)
    for entry in raw["subprocessor_names"]:
        url = urlsplit(entry["proof"]["record"])
        if url.path in ("", "/") or suffixes.registered(url.hostname or "") in own:
            return False
    return True


def test_a_subprocessor_name_is_proved_by_another_companys_listing_page() -> None:
    named = {v: raw for v, raw in SHIPPED["vendors"].items() if raw.get("subprocessor_names")}
    homepages = {v for v, raw in named.items() if not _a_listing_page(raw)}
    assert homepages == AWAITING_A_LISTING_PAGE
    assert "Marketo" not in homepages and "SendGrid" not in homepages
