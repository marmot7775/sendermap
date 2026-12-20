"""DMARC report addresses for a name with no DMARC record of its own: receivers apply the record
the DNS tree walk finds (RFC 9989 sections 4.10 and 4.10.1), so its rua and ruf receive the
name's reports and are credited, with the record's own name as the evidence."""

from conftest import Zone, context

from sendermap.model import Kind, Observed, Severity
from sendermap.sources import reports

AGARI = "rua=mailto:x@rua.agari.com"
PARENT_GRANT = "example.com._report._dmarc.rua.agari.com"


async def collect(zone: Zone, domain: str) -> Observed:
    return await reports.collect(context(zone, domain))


def dmarc_names(zone: Zone) -> list[str]:
    return [name for name, rtype in zone.asked if name.startswith("_dmarc.") and rtype == "TXT"]


async def test_a_subdomain_without_a_record_is_credited_from_its_parents_record() -> None:
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", f"v=DMARC1; p=reject; {AGARI}")
        .add(PARENT_GRANT, "TXT", "v=DMARC1;")
    )
    observed = await collect(zone, "mail.example.com")
    (claim,) = observed.claims
    assert (claim.service, claim.kind, claim.where) == (
        "Agari",
        Kind.DMARC_REPORTS,
        "mail.example.com",
    )
    assert claim.evidence.name == "_dmarc.example.com"
    assert [e.name for e in claim.supporting] == [PARENT_GRANT]
    (note,) = observed.findings
    assert note.severity is Severity.NOTE
    assert note.title == "mail.example.com takes its DMARC record from example.com"
    assert "_dmarc.mail.example.com" in note.detail and "RFC 9989 section 4.10" in note.detail
    assert [e.name for e in note.evidence] == ["_dmarc.mail.example.com", "_dmarc.example.com"]
    assert observed.gaps == ()


async def test_the_authorization_is_asked_for_the_name_the_record_came_from() -> None:
    # RFC 9990 section 4, step 3: the domain name from which the policy was retrieved.
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", f"v=DMARC1; p=none; {AGARI}")
        .add("mail.example.com._report._dmarc.rua.agari.com", "TXT", "v=DMARC1;")
    )
    observed = await collect(zone, "mail.example.com")
    assert observed.claims == ()
    titles = [f.title for f in observed.findings]
    assert "DMARC reports for example.com to rua.agari.com are not authorized" in titles


async def test_an_address_in_the_parents_own_domain_needs_no_authorization() -> None:
    zone = Zone().add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:d@example.com")
    observed = await collect(zone, "mail.example.com")
    assert observed.claims == () and observed.unknowns == ()
    assert [f.severity for f in observed.findings] == [Severity.NOTE]


async def test_a_record_at_the_name_itself_stops_the_walk() -> None:
    zone = (
        Zone()
        .add("_dmarc.mail.example.com", "TXT", "v=DMARC1; p=none")
        .add("_dmarc.example.com", "TXT", f"v=DMARC1; p=reject; {AGARI}")
    )
    observed = await collect(zone, "mail.example.com")
    assert observed.claims == () and observed.findings == ()
    assert dmarc_names(zone) == ["_dmarc.mail.example.com"]


async def test_the_record_with_the_fewest_labels_is_the_organizational_domains() -> None:
    # RFC 9989 section 4.10.2, step 3: neither record has a psd tag.
    zone = (
        Zone()
        .add("_dmarc.mail.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:a@rua.agari.com")
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:r@example.com")
    )
    observed = await collect(zone, "a.mail.example.com")
    assert observed.claims == ()
    (note,) = observed.findings
    assert note.title == "a.mail.example.com takes its DMARC record from example.com"
    assert dmarc_names(zone) == [
        "_dmarc.a.mail.example.com",
        "_dmarc.mail.example.com",
        "_dmarc.example.com",
        "_dmarc.com",
    ]


async def test_psd_n_ends_the_walk_at_that_record() -> None:
    zone = (
        Zone()
        .add("_dmarc.mail.example.com", "TXT", f"v=DMARC1; p=none; psd=n; {AGARI}")
        .add("mail.example.com._report._dmarc.rua.agari.com", "TXT", "v=DMARC1")
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject")
    )
    observed = await collect(zone, "a.mail.example.com")
    (claim,) = observed.claims
    assert claim.service == "Agari"
    assert claim.evidence.name == "_dmarc.mail.example.com"
    assert "_dmarc.example.com" not in dmarc_names(zone)


async def test_a_public_suffix_record_applies_when_the_organizational_domain_has_none() -> None:
    # psd=y at example.com makes mail.example.com the organizational domain (section 4.10.2,
    # step 2); with no record there, the PSD record is the one applied (section 4.10.1).
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", f"v=DMARC1; p=reject; psd=y; {AGARI}")
        .add(PARENT_GRANT, "TXT", "v=DMARC1")
    )
    observed = await collect(zone, "a.mail.example.com")
    (claim,) = observed.claims
    assert claim.evidence.name == "_dmarc.example.com"


async def test_several_records_at_a_step_count_as_none_and_the_walk_goes_on() -> None:
    zone = (
        Zone()
        .add("_dmarc.example.com", "TXT", "v=DMARC1; p=none", "v=DMARC1; p=reject")
        .add("_dmarc.com", "TXT", f"v=DMARC1; p=reject; psd=y; {AGARI}")
        .add("com._report._dmarc.rua.agari.com", "TXT", "v=DMARC1")
    )
    observed = await collect(zone, "mail.example.com")
    assert [c.evidence.name for c in observed.claims] == ["_dmarc.com"]


async def test_a_failed_lookup_in_the_walk_is_a_gap_and_credits_nothing() -> None:
    zone = Zone(failing={"_dmarc.example.com"}).add("_dmarc.com", "TXT", f"v=DMARC1; {AGARI}")
    observed = await collect(zone, "mail.example.com")
    assert observed.claims == () and observed.findings == ()
    (gap,) = observed.gaps
    assert gap.asked == "DMARC: TXT at _dmarc.example.com"
    assert "_dmarc.com" not in dmarc_names(zone)


async def test_no_record_anywhere_is_silence_down_to_the_top_level_domain() -> None:
    zone = Zone()
    observed = await collect(zone, "mail.example.com")
    assert observed == Observed()
    assert dmarc_names(zone) == ["_dmarc.mail.example.com", "_dmarc.example.com", "_dmarc.com"]


async def test_a_long_name_skips_to_seven_labels_after_the_first_query() -> None:
    zone = Zone()
    await collect(zone, "a.b.c.d.e.f.g.h.i.j.mail.example.com")
    assert dmarc_names(zone) == [
        "_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com",
        "_dmarc.g.h.i.j.mail.example.com",
        "_dmarc.h.i.j.mail.example.com",
        "_dmarc.i.j.mail.example.com",
        "_dmarc.j.mail.example.com",
        "_dmarc.mail.example.com",
        "_dmarc.example.com",
        "_dmarc.com",
    ]
