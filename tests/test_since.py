"""--since: today's map against an earlier one saved with --json. Services added, gone and with a
new tier, risks and warnings new and cleared, and the line between gone and not checked this
time: a source one run did not check never reads as a change."""

import asyncio
import copy
import io
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import CHECKED, Zone
from rich.console import Console
from test_dkim_plan import google
from test_engine import KEY, acme
from test_schema import errors

from sendermap import cli, map_domain
from sendermap.compare import Changes, compare, earlier
from sendermap.model import SenderMap
from sendermap.render import changes as changed
from sendermap.render import markdown, text

Map = dict[str, Any]


async def mapped(zone: Any, http: httpx.AsyncClient, domain: str = "acme.test", **opts: Any) -> Map:
    """The map of a fake zone, as the plain JSON --json writes and --since reads."""
    opts.setdefault("use_web", False)
    result = await map_domain(domain, checked_at=CHECKED, resolver=zone, http=http, **opts)
    data: Map = json.loads(json.dumps(result.to_dict(), default=str))
    return data


def said(found: Changes) -> list[str]:
    return changed.lines(found)


def service(data: Map, name: str) -> Map:
    return next(s for s in data["services"] if s["name"] == name)


def without(data: Map, name: str) -> Map:
    data = copy.deepcopy(data)
    data["services"] = [s for s in data["services"] if s["name"] != name]
    return data


def with_service(data: Map, name: str, kind: str, where: str, record: str = "") -> Map:
    """The map with one more service, found by one claim of `kind` at `where`."""
    data = copy.deepcopy(data)
    evidence = {"name": record or where, "rtype": "TXT", "value": "v", "checked_at": "x"}
    claim = {"service": name, "kind": kind, "where": where, "evidence": evidence}
    data["services"].append(
        {"name": name, "category": "Email", "tier": "Likely", "role": "sender", "claims": [claim]}
    )
    return data


# ---------------------------------------------------------------- plain changes


async def test_the_same_map_twice_says_nothing_changed_in_one_line(
    offline: httpx.AsyncClient,
) -> None:
    data = await mapped(acme(), offline)
    found = compare(data, data)
    assert not found.changed
    assert said(found) == ["Nothing changed since the map made 2026-10-09 12:00 UTC."]


async def test_a_service_found_now_through_a_source_both_runs_checked_is_added(
    offline: httpx.AsyncClient,
) -> None:
    before = acme()
    del before.cnames["bounce.acme.test"]
    found = compare(await mapped(before, offline), await mapped(acme(), offline))
    (added,) = found.services.added
    assert (added.service, added.tier, added.where) == ("SparkPost", "Configured", ("acme.test",))
    assert not added.not_checked and found.changed
    assert "Added: SparkPost, set up to send, at acme.test." in said(found)


async def test_a_service_no_longer_found_where_this_run_looked_is_gone(
    offline: httpx.AsyncClient,
) -> None:
    after = acme()
    del after.cnames["bounce.acme.test"]
    found = compare(await mapped(acme(), offline), await mapped(after, offline))
    (gone,) = found.services.gone
    assert gone.service == "SparkPost" and not found.services.not_checked
    assert "Gone: SparkPost, was set up to send, at acme.test." in said(found)


async def test_a_tier_change_says_the_old_tier_and_the_new(offline: httpx.AsyncClient) -> None:
    after = acme()
    after.records[("acme.test", "TXT")] = [
        "v=spf1 include:_spf.google.com include:servers.mcsv.net "
        "include:spf.protection.outlook.com ~all",
        "MS=ms12345678",
    ]
    found = compare(await mapped(acme(), offline), await mapped(after, offline))
    (moved,) = found.services.tier_changed
    assert (moved.service, moved.old, moved.new) == ("Microsoft 365", "Account only", "Configured")
    assert "Status changed: Microsoft 365, account only to set up to send." in said(found)


async def test_a_service_found_at_a_new_name_is_keyed_by_that_name(
    offline: httpx.AsyncClient,
) -> None:
    after = acme().add("news.acme.test", "TXT", "v=spf1 include:servers.mcsv.net ~all")
    after.add("news.acme.test", "MX", "10 mx.news.acme.test")
    before, now = await mapped(acme(), offline), await mapped(after, offline)
    assert "news.acme.test" in {c["where"] for c in service(now, "Mailchimp")["claims"]}
    found = compare(before, now)
    assert ("Mailchimp", "news.acme.test", "added") in {
        (n.service, n.where, n.change) for n in found.services.names
    }
    assert "Now also found: Mailchimp at news.acme.test." in said(found)
    back = compare(now, before)
    assert ("Mailchimp", "news.acme.test", "gone") in {
        (n.service, n.where, n.change) for n in back.services.names
    }


async def test_risks_new_and_cleared_are_keyed_by_severity_and_title(
    offline: httpx.AsyncClient,
) -> None:
    after = acme()
    after.records[("acme.test", "TXT")] = [
        "v=spf1 include:_spf.google.com include:servers.mcsv.net +all",
        "MS=ms12345678",
    ]
    before, now = await mapped(acme(), offline), await mapped(after, offline)
    found = compare(before, now)
    assert [(c.severity, c.title) for c in found.findings.new] == [
        ("risk", "SPF at acme.test authorizes every server")
    ]
    assert "New risk: SPF at acme.test authorizes every server." in said(found)
    back = compare(now, before)
    assert [c.title for c in back.findings.cleared] == ["SPF at acme.test authorizes every server"]
    assert "Cleared risk: SPF at acme.test authorizes every server." in said(back)


# ---------------------------------------------------------------- not checked this time


async def test_a_service_found_on_the_website_is_not_gone_when_the_website_was_not_read(
    offline: httpx.AsyncClient,
) -> None:
    now = await mapped(acme(), offline)  # use_web=False: the website was not read
    before = with_service(
        now, "Intercom", "website loads a script or stylesheet from it", "acme.test"
    )
    found = compare(before, now)
    assert not found.services.gone and not found.changed
    (unchecked,) = found.services.not_checked
    assert (unchecked.service, unchecked.not_checked) == ("Intercom", ("the website",))
    assert said(found) == [
        "Nothing changed in what both runs checked since the map made 2026-10-09 12:00 UTC.",
        "Not checked this time: Intercom, was likely sends, at acme.test. "
        "This run did not check the website.",
    ]


async def test_a_service_from_the_website_is_new_to_the_map_when_the_earlier_run_skipped_it(
    offline: httpx.AsyncClient,
) -> None:
    before = await mapped(acme(), offline)
    now = with_service(
        before, "Intercom", "website loads a script or stylesheet from it", "acme.test"
    )
    now["gaps"] = [g for g in now["gaps"] if g["asked"] != "the website"]
    found = compare(before, now)
    assert not found.services.added
    (fresh,) = found.services.new_to_map
    assert fresh.not_checked == ("the website",)
    assert (
        "New to the map: Intercom, likely sends, at acme.test. "
        "The earlier run did not check the website."
    ) in said(found)


async def test_a_subdomain_service_is_not_gone_when_subdomains_were_not_searched(
    offline: httpx.AsyncClient,
) -> None:
    searched = await mapped(acme(), offline)
    skipped = await mapped(acme(), offline, use_subdomains=False)
    found = compare(searched, skipped)
    assert not found.services.gone and not found.findings.cleared
    (mailgun,) = found.services.not_checked
    assert (mailgun.service, mailgun.not_checked) == ("Mailgun", ("sending subdomains",))
    back = compare(skipped, searched)
    assert not back.services.added and not back.findings.new
    assert [c.service for c in back.services.new_to_map] == ["Mailgun"]
    assert [c.not_checked for c in back.findings.new_to_map] == [("sending subdomains",)]


async def test_a_service_from_certificate_logs_is_not_gone_when_ct_is_off_now(
    offline: httpx.AsyncClient,
) -> None:
    now = await mapped(acme(), offline)
    before = with_service(
        now,
        "Shopify",
        "CNAME into its zone at a name from certificate logs",
        "shop.acme.test",
        "shop.acme.test",
    )
    before["ct"] = {**before["ct"], "status": "read"}
    # A name the certificate logs gave, credited through an ordinary record, is not gone either.
    before = with_service(before, "Postmark", "included in SPF", "pm.acme.test")
    found = compare(before, now)
    assert not found.services.gone
    assert {(c.service, c.not_checked) for c in found.services.not_checked} == {
        ("Shopify", ("the certificate logs (--ct)",)),
        ("Postmark", ("the certificate logs (--ct)",)),
    }


async def test_a_name_gone_from_a_full_subdomain_search_is_gone(
    offline: httpx.AsyncClient,
) -> None:
    now = await mapped(acme(), offline)
    before = with_service(now, "Postmark", "included in SPF", "pm.acme.test")
    (gone,) = compare(before, now).services.gone
    assert gone.service == "Postmark"


async def test_a_selector_the_early_stop_skipped_is_not_checked_not_gone(
    offline: httpx.AsyncClient,
) -> None:
    def zone() -> Zone:
        return google("plan.test").add("mailjet._domainkey.plan.test", "TXT", KEY)

    opts = {"use_subdomains": False}
    full = await mapped(zone(), offline, "plan.test", **opts)
    early = await mapped(zone(), offline, "plan.test", stop_early=True, **opts)
    assert "Mailjet" in [s["name"] for s in full["services"]]
    assert "Mailjet" not in [s["name"] for s in early["services"]]
    found = compare(full, early)
    assert not found.services.gone
    (mailjet,) = found.services.not_checked
    assert mailjet.not_checked == ("the DKIM selector mailjet at plan.test",)
    back = compare(early, full)
    assert [c.service for c in back.services.new_to_map] == ["Mailjet"]


async def test_a_selector_whose_lookup_failed_is_not_checked_not_gone(
    offline: httpx.AsyncClient,
) -> None:
    def zone() -> Zone:
        z = acme()
        z.records[("acme.test", "TXT")] = ["v=spf1 include:_spf.google.com ~all"]
        return z  # Mailchimp is left with its k2 key alone

    failing = zone()
    failing.timeouts |= {("k2._domainkey.acme.test", "TXT"), ("k2._domainkey.acme.test", "CNAME")}
    found = compare(await mapped(zone(), offline), await mapped(failing, offline))
    assert not found.services.gone
    (mailchimp,) = found.services.not_checked
    assert mailchimp.service == "Mailchimp"
    assert mailchimp.not_checked == ("the DKIM selector k2 at acme.test",)


async def test_a_cname_label_whose_lookup_failed_is_not_checked_not_gone(
    offline: httpx.AsyncClient,
) -> None:
    failing = acme()
    failing.timeouts.add(("bounce.acme.test", "CNAME"))
    found = compare(await mapped(acme(), offline), await mapped(failing, offline))
    assert not found.services.gone
    (sparkpost,) = found.services.not_checked
    assert sparkpost.not_checked == ("the CNAME at bounce.acme.test",)


async def test_a_failed_lookup_at_the_name_leaves_its_services_and_findings_not_checked(
    offline: httpx.AsyncClient,
) -> None:
    failing = acme()
    failing.timeouts.add(("acme.test", "TXT"))
    found = compare(await mapped(acme(), offline), await mapped(failing, offline))
    assert not found.services.gone and not found.findings.cleared and not found.changed
    (microsoft,) = found.services.not_checked
    assert microsoft.not_checked == ("verification tokens at acme.test",)
    assert {c.not_checked for c in found.findings.not_checked} == {("the TXT record at acme.test",)}


async def test_a_tier_that_fell_because_a_source_was_not_checked_says_so(
    offline: httpx.AsyncClient,
) -> None:
    failing = acme()
    failing.timeouts.add(("bounce.acme.test", "CNAME"))
    before = await mapped(acme(), offline)
    now = with_service(
        await mapped(failing, offline),
        "SparkPost",
        "DKIM key named for it",
        "acme.test",
        "sparkpost._domainkey.acme.test",
    )
    found = compare(before, now)
    (moved,) = found.services.tier_changed
    assert (moved.old, moved.new) == ("Configured", "Likely")
    assert moved.not_checked == ("the CNAME at bounce.acme.test",)
    assert said(found)[0] == (
        "Status changed: SparkPost, set up to send to likely sends. "
        "This run did not check the CNAME at bounce.acme.test."
    )


# ---------------------------------------------------------------- an older map


def old_format(data: Map) -> Map:
    """The map as an early sendermap/1 release wrote it: none of the fields added since."""
    data = copy.deepcopy(data)
    for key in ("checked", "ct", "absences", "reconciliation", "story", "subdomains_checked"):
        data.pop(key, None)
    for gap in data["gaps"]:
        for key in ("kind", "count", "cap"):
            gap.pop(key, None)
    for row in data["services"]:
        row.pop("setups", None)
        for claim in row["claims"]:
            claim.pop("supporting", None)
    return data


async def test_an_old_map_lacking_newer_fields_still_compares(offline: httpx.AsyncClient) -> None:
    before = acme()
    del before.cnames["bounce.acme.test"]
    old = old_format(await mapped(before, offline))
    now = await mapped(acme(), offline)
    assert earlier(old, "acme.test") is old
    found = compare(old, now)
    assert [c.service for c in found.services.added] == ["SparkPost"]
    assert not found.services.gone and not found.services.new_to_map
    assert compare(old_format(now), old_format(now)).changed is False


async def test_an_old_map_without_gap_kinds_still_reads_the_website_as_not_read(
    offline: httpx.AsyncClient,
) -> None:
    before = old_format(await mapped(acme(), offline))  # its gaps say "the website", no kind
    now = with_service(
        await mapped(acme(), offline),
        "Intercom",
        "website loads a script or stylesheet from it",
        "acme.test",
    )
    (fresh,) = compare(before, now).services.new_to_map
    assert fresh.not_checked == ("the website",)


# ---------------------------------------------------------------- the command line


@pytest.fixture
def zone(monkeypatch: pytest.MonkeyPatch) -> Zone:
    """The CLI's resolver replaced by the acme zone, which records every question asked."""
    z = acme()
    monkeypatch.setattr(cli, "SystemResolver", lambda: z)
    return z


OFFLINE = ["--no-web", "--no-subdomains"]  # no web page or certificate log is asked for


def saved(tmp_path: Path, data: object, raw: str | None = None) -> str:
    path = tmp_path / "old.json"
    path.write_text(raw if raw is not None else json.dumps(data), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        (None, "cannot read {path}: No such file or directory"),
        ("not json {", "{path} is not JSON"),
        (json.dumps({"schema": "sendermap/2", "domain": "acme.test"}), "{path} is not a "),
        (json.dumps([1, 2]), "{path} is not a sendermap/1 map"),
        (
            json.dumps({"schema": "sendermap/1", "domain": "other.test", "services": []}),
            "{path} is a map of other.test, not acme.test",
        ),
    ],
    ids=["missing", "not-json", "other-schema", "not-a-map", "other-domain"],
)
def test_a_since_file_that_will_not_do_is_refused_before_any_lookup(
    zone: Zone,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    contents: str | None,
    message: str,
) -> None:
    path = str(tmp_path / "old.json") if contents is None else saved(tmp_path, None, contents)
    assert cli.main(["acme.test", "--since", path, *OFFLINE]) == cli.BAD_INPUT == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith(f"sendermap: {message.format(path=path)}")
    assert err.count("\n") == 1
    assert zone.asked == []  # refused before a single DNS question


def test_a_since_file_for_a_url_of_the_same_domain_is_accepted(
    zone: Zone, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["acme.test", "--json", *OFFLINE]) == 0
    path = saved(tmp_path, None, capsys.readouterr().out)
    assert cli.main(["https://www.ACME.test/", "--since", path, "--json", *OFFLINE]) == 0
    assert json.loads(capsys.readouterr().out)["changes"]["changed"] is False


def test_since_adds_a_changes_block_to_the_json_and_a_section_to_each_view(
    zone: Zone, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["acme.test", "--json", *OFFLINE]) == 0
    old = json.loads(capsys.readouterr().out)
    path = saved(tmp_path, without(old, "SparkPost"))

    assert cli.main(["acme.test", "--since", path, "--json", *OFFLINE]) == 0
    data = json.loads(capsys.readouterr().out)
    assert errors(data) == []
    block = data["changes"]
    assert block["since"] == old["run"]["checked_at"] and block["changed"] is True
    assert [c["service"] for c in block["services"]["added"]] == ["SparkPost"]
    assert set(block["services"]) == {
        "added",
        "new_to_map",
        "gone",
        "not_checked",
        "tier_changed",
        "names",
    }
    assert set(block["findings"]) == {"new", "new_to_map", "cleared", "not_checked"}

    assert cli.main(["acme.test", "--since", path, "--markdown", *OFFLINE]) == 0
    shown = capsys.readouterr().out
    assert "\n## Since the earlier map\n" in shown
    assert "- Added: SparkPost, set up to send, at acme.test." in shown

    assert cli.main(["acme.test", "--since", path, *OFFLINE]) == 0
    shown = capsys.readouterr().out
    assert "Since the earlier map" in shown and "Added: SparkPost" in shown


def test_without_since_the_output_is_what_it_was(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    result = _fixed_map()

    async def fixed(_: object) -> SenderMap:
        return result

    monkeypatch.setattr(cli, "_map", fixed)
    assert cli.main(["acme.test", "--json"]) == 0
    assert capsys.readouterr().out == json.dumps(result.to_dict(), indent=2, default=str) + "\n"
    assert cli.main(["acme.test", "--markdown"]) == 0
    assert capsys.readouterr().out == markdown.render(result)
    target = tmp_path / "map.txt"
    assert cli.main(["acme.test", "--output", str(target)]) == 0
    expected = io.StringIO()
    text.render(result, Console(file=expected, color_system=None, width=100))
    assert target.read_text(encoding="utf-8") == expected.getvalue()


def _fixed_map() -> SenderMap:
    """One map of the acme zone, made outside the command line."""

    def refuse(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[])
        raise AssertionError(f"test tried to reach {request.url}")

    async def make() -> SenderMap:
        async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as http:
            return await map_domain(
                "acme.test", checked_at=CHECKED, resolver=acme(), http=http, use_web=False
            )

    return asyncio.run(make())


def test_help_names_the_since_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    shown = " ".join(capsys.readouterr().out.split())
    assert "--since FILE" in shown and "not checked this time" in shown
