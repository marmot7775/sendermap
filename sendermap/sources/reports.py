"""Report addresses: where the domain sends its DMARC and TLS reports. A service found only
here receives reports; it does not send the domain's mail.

A DMARC report address outside the domain receives reports only when its domain says it takes
them for this one (RFC 9990 section 4 for aggregate reports, RFC 9991 section 5 for failure
reports): a v=DMARC1 record at `<domain>._report._dmarc.<report domain>`. Without one, receivers
ignore the address, so it is a finding and not credited. TLS-RPT (RFC 8460) has no such check.

A name with no DMARC record of its own takes the record the DNS tree walk finds (RFC 9989
sections 4.10 and 4.10.1): the organizational domain's, or the public suffix domain's when the
organizational domain has none. That record's addresses receive the name's reports, so they are
credited, with the record's own name as the evidence and a note saying where it came from."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from .. import suffixes
from ..dns import Answer
from ..model import Claim, Evidence, Finding, Gap, GapKind, Kind, Observed, Severity, Unknown
from . import Context, negative

DMARC_TAGS = ("rua", "ruf")
_KINDS = {"rua": "aggregate", "ruf": "failure"}
NAME_LIMIT = 253  # octets in a DNS name, without the final dot
WALK_LABELS = 7  # a longer name's walk goes straight to its last seven labels (section 4.10)


@dataclass(frozen=True, slots=True)
class _Policy:
    """The DMARC record receivers apply to the mapped name: the name it was found at, without
    _dmarc, and the record."""

    domain: str
    record: str


def versioned(answer: Answer, version: str) -> list[str]:
    """The records a receiver counts as `version` records: those whose first tag is exactly it.

    For DMARC (`DMARC1`, RFC 9989 section 4.8) the tag name is not case sensitive and spaces
    may sit around the "=", but the value is: v=dmarc1 and v=DMARC10 are not v=DMARC1. For
    TLS-RPT (`TLSRPTv1`, RFC 8460 section 3) the whole of "v=TLSRPTv1" is case sensitive, with
    no spaces. Spaces around the ";" are allowed in both."""
    return [r for r in answer.records if _version(r, version) == "exact"]


def _version(record: str, version: str) -> str:
    """The word "exact" when the record's first tag is v=`version` as the standard writes it, "near"
    when it is only by a case-blind, space-blind reading (a record receivers ignore), and ""
    when it is some other record."""
    first = record.split(";", 1)[0].rstrip(" \t")
    key, sep, value = first.partition("=")
    if not sep or key.strip().lower() != "v" or value.strip().lower() != version.lower():
        return ""
    if version == "TLSRPTv1":
        return "exact" if first == f"v={version}" else "near"
    return "exact" if value.strip() == version else "near"


def report_domains(record: str, tags: tuple[str, ...]) -> list[str]:
    """Domains of every mailto: address in the given tags, in order, without repeats."""
    found: list[str] = []
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if not sep or key.strip().lower() not in tags:
            continue
        for raw in value.split(","):
            uri = raw.strip()
            if not uri.lower().startswith("mailto:"):
                continue
            # RFC 6068: header fields after "?" are not the recipient; "!" starts a size limit.
            local, at, domain = uri[7:].split("?")[0].split("!")[0].strip().partition("@")
            domain = domain.lower().rstrip(".")
            if at and local and domain and "@" not in domain and domain not in found:
                found.append(domain)
    return found


async def collect(ctx: Context) -> Observed:
    dmarc, tlsrpt = await asyncio.gather(
        ctx.dns.txt(f"_dmarc.{ctx.domain}"), ctx.dns.txt(f"_smtp._tls.{ctx.domain}")
    )
    observed = Observed()
    for answer, record_name, version in (
        (dmarc, "DMARC", "DMARC1"),
        (tlsrpt, "TLS-RPT", "TLSRPTv1"),
    ):
        observed += _read(ctx, answer, record_name, version)
    walked, policy = await _policy(ctx, dmarc)
    observed += walked
    if policy:
        observed += await _addresses(
            ctx, policy, DMARC_TAGS, Kind.DMARC_REPORTS, "DMARC reports go to"
        )
    if len(tls := versioned(tlsrpt, "TLSRPTv1")) == 1:
        observed += await _addresses(
            ctx, _Policy(ctx.domain, tls[0]), ("rua",), Kind.TLSRPT_REPORTS, "TLS reports go to"
        )
    return observed


def _read(ctx: Context, answer: Answer, record_name: str, version: str) -> Observed:
    """What one answer says before any address is read: a gap when it failed, and a finding for
    a record receivers ignore or for more than one record."""
    observed = Observed()
    if not answer.answered:
        asked = f"{record_name}: TXT at {answer.name}"
        observed += Observed(gaps=(Gap(asked, answer.status.value, GapKind.REPORTS, 1),))
    records = versioned(answer, version)
    if not records and (near := [r for r in answer.records if _version(r, version)]):
        observed += Observed(findings=(_ignored(ctx, answer.name, record_name, near),))
    if len(records) > 1:
        observed += Observed(findings=(_several(ctx, answer.name, record_name, records),))
    return observed


async def _addresses(
    ctx: Context, policy: _Policy, tags: tuple[str, ...], kind: Kind, label: str
) -> Observed:
    """Each report address outside the record's own domain, checked and credited."""
    observed = Observed()
    evidence = Evidence(f"{_PREFIX[kind]}.{policy.domain}", "TXT", policy.record, ctx.checked_at)
    hosts = [h for h in report_domains(policy.record, tags) if not _own(h, policy.domain)]
    checks = await asyncio.gather(*(_authorized(ctx, h, policy, kind) for h in hosts))
    for host, check in zip(hosts, checks, strict=True):
        observed += _credit(ctx, host, kind=kind, label=label, evidence=evidence, check=check)
    return observed


_PREFIX = {Kind.DMARC_REPORTS: "_dmarc", Kind.TLSRPT_REPORTS: "_smtp._tls"}


# ---------------------------------------------------------------- the DNS tree walk


async def _policy(ctx: Context, first: Answer) -> tuple[Observed, _Policy | None]:
    """The DMARC record receivers apply to the mapped name (RFC 9989 section 4.10.1): its own
    when it has exactly one, else the one the tree walk finds, with a note saying where. A
    lookup that fails stops the walk as a gap, since a receiver would not decide either."""
    if not first.answered:
        return Observed(), None
    if len(own := versioned(first, "DMARC1")) == 1:
        return Observed(), _Policy(ctx.domain, own[0])
    observed, found = Observed(), []
    for target in _walk_targets(ctx.domain):
        answer = await ctx.dns.txt(f"_dmarc.{target}")
        if not answer.answered:
            asked = f"DMARC: TXT at {answer.name}"
            gap = Gap(asked, answer.status.value, GapKind.REPORTS, 1)
            return observed + Observed(gaps=(gap,)), None
        records = versioned(answer, "DMARC1")
        if len(records) > 1:
            observed += Observed(findings=(_several(ctx, answer.name, "DMARC", records),))
        if len(records) == 1:
            found.append(_Policy(target, records[0]))
            if _tag(records[0], "psd") in ("n", "y"):
                break
    if not (policy := _applied(found)):
        return observed, None
    return observed + Observed(findings=(_inherited(ctx, first, policy),)), policy


def _walk_targets(domain: str) -> list[str]:
    """The names the tree walk asks at after the domain itself, nearest first, down to the
    top-level domain (RFC 9989 section 4.10.1): the parent, or for a name of more than eight
    labels its last seven labels first."""
    labels = domain.split(".")
    start = len(labels) - 1 if len(labels) <= 8 else WALK_LABELS
    return [".".join(labels[-n:]) for n in range(start, 0, -1)]


def _applied(found: list[_Policy]) -> _Policy | None:
    """The record a receiver applies from the walk's records, nearest first (RFC 9989 sections
    4.10.1 and 4.10.2): the organizational domain's, which is the first with psd=n, the name one
    label below the first psd=y, or the record with the fewest labels; or, when the
    organizational domain has no record, the public suffix domain's psd=y record."""
    for index, policy in enumerate(found):
        psd = _tag(policy.record, "psd")
        if psd == "n":
            return policy
        if psd == "y":
            below = next(
                (p for p in found[:index] if p.domain.count(".") == policy.domain.count(".") + 1),
                None,
            )
            return below or policy
    return found[-1] if found else None


def _tag(record: str, name: str) -> str:
    """One tag's value from a DMARC record, lower case, or empty when the record has none."""
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip().lower() == name:
            return value.strip().lower()
    return ""


def _inherited(ctx: Context, first: Answer, policy: _Policy) -> Finding:
    """The mapped name has no DMARC record of its own, so a parent's applies."""
    where = f"_dmarc.{policy.domain}"
    if versioned(first, "DMARC1"):
        own = "publishes more than one DMARC record, and receivers use none of them"
    else:
        own = "has no DMARC record receivers read" if first.records else "has no DMARC record"
    return Finding(
        Severity.NOTE,
        f"{ctx.domain} takes its DMARC record from {policy.domain}",
        f"{first.name} {own}, so receivers apply the one the DNS tree walk finds at {where} "
        f"(RFC 9989 section 4.10). Its policy covers {ctx.domain}'s mail and its report "
        "addresses receive the reports, so they are credited here.",
        (
            negative(first, ctx.checked_at) if not first.records else _first(ctx, first),
            Evidence(where, "TXT", policy.record, ctx.checked_at),
        ),
    )


def _first(ctx: Context, answer: Answer) -> Evidence:
    """The records at a name, joined, as one piece of evidence."""
    return Evidence(answer.name, "TXT", " | ".join(answer.records), ctx.checked_at)


def _own(host: str, domain: str) -> bool:
    """The domain itself, a name under it, or a name above it that is not a public suffix: one
    organizational domain, so no authorization is needed and nothing outside the domain is
    credited. Under a public suffix domain, whose record the walk can reach, every name is
    another owner's."""
    above = domain.endswith("." + host) and not suffixes.is_public(host)
    below = host.endswith("." + domain) and not suffixes.is_public(domain)
    return host == domain or below or above


@dataclass(frozen=True, slots=True)
class _Check:
    """What the external destination check found for one report host. `sent` is False when
    receivers send it no report; `supporting` holds the record that authorizes it, `finding`
    says why it is not, or may not be, authorized, and `gap` that the check could not be read."""

    sent: bool = True
    supporting: tuple[Evidence, ...] = ()
    finding: Finding | None = None
    gap: Gap | None = None


async def _authorized(ctx: Context, host: str, policy: _Policy, kind: Kind) -> _Check:
    """Run RFC 9990 section 4 for one outside DMARC report host, at the name the record was
    retrieved from (step 3); TLS-RPT hosts need none."""
    if kind is not Kind.DMARC_REPORTS:
        return _Check()
    name = f"{policy.domain}._report._dmarc.{host}"
    shown = Evidence(f"_dmarc.{policy.domain}", "TXT", policy.record, ctx.checked_at)
    if len(name) > NAME_LIMIT:
        why = f"{name} is longer than a DNS name can be, so it cannot be asked"
        return _Check(sent=False, finding=_unauthorized(policy.domain, host, why, (shown,)))
    answer = await ctx.dns.txt(name)
    if not answer.answered:
        asked = f"DMARC report authorization: TXT at {name}"
        return _Check(gap=Gap(asked, answer.status.value, GapKind.REPORTS, 1))
    granted = versioned(answer, "DMARC1")
    if not granted:
        return _denied(policy.domain, host, name, (shown, negative(answer, ctx.checked_at)))
    return _granted(ctx, host, name, shown, granted)


def _denied(domain: str, host: str, name: str, shown: tuple[Evidence, ...]) -> _Check:
    """No v=DMARC1 record at the authorization name: not sent, unless the host may share the
    record's organizational domain, where none is needed."""
    if _may_share_parent(host, domain):
        return _Check(finding=_unsure(domain, host, name, shown))
    why = f"{name} publishes no v=DMARC1 record"
    return _Check(sent=False, finding=_unauthorized(domain, host, why, shown))


def _granted(ctx: Context, host: str, name: str, policy: Evidence, granted: list[str]) -> _Check:
    """Authorized, unless the authorizing record points a kind of report at another host."""
    record = policy.value
    supporting = tuple(Evidence(name, "TXT", r, ctx.checked_at) for r in granted)
    wanted = [t for t in DMARC_TAGS if host in report_domains(record, (t,))]
    elsewhere = [t for t in wanted if _redirected(granted, t, host)]
    if not elsewhere:
        return _Check(supporting=supporting)
    why = (
        f"{name}, which authorizes it, points {' and '.join(elsewhere)} at another host, and "
        "receivers then send to neither"
    )
    which = "DMARC" if elsewhere == wanted else f"DMARC {_KINDS[elsewhere[0]]}"
    domain = policy.name.removeprefix("_dmarc.")
    finding = _unauthorized(domain, host, why, (policy, *supporting), which)
    return _Check(sent=elsewhere != wanted, supporting=supporting, finding=finding)


def _redirected(granted: list[str], tag: str, host: str) -> bool:
    """Whether an authorizing record overrides `tag` with an address at another host (RFC 9990
    section 4, step 9): receivers then send that kind of report nowhere."""
    return any(h != host for r in granted for h in report_domains(r, (tag,)))


def _may_share_parent(host: str, domain: str) -> bool:
    """Whether the two names sit in one registered domain (two names under example.co.uk), so
    they may be one organizational domain, which this map does not work out. Two names that
    share only a public suffix, such as co.uk, are two owners' domains."""
    shared = suffixes.registered(host)
    return shared is not None and shared == suffixes.registered(domain)


def _credit(
    ctx: Context, host: str, *, kind: Kind, label: str, evidence: Evidence, check: _Check
) -> Observed:
    """A report host as the map shows it: credited unless receivers send it nothing, with the
    check's finding or gap beside it."""
    observed = Observed(
        findings=(check.finding,) if check.finding else (),
        gaps=(check.gap,) if check.gap else (),
    )
    if not check.sent:
        return observed
    if service := ctx.catalog.reporting(host):
        claim = Claim(service, kind, ctx.domain, evidence, check.supporting)
        return observed + Observed(claims=(claim,))
    return observed + Observed(unknowns=(Unknown(label, host, ctx.domain, evidence),))


def _unauthorized(
    domain: str, host: str, why: str, evidence: tuple[Evidence, ...], which: str = "DMARC"
) -> Finding:
    """Receivers send no report of this kind to the host, for the record at `domain`."""
    return Finding(
        Severity.WARNING,
        f"{which} reports for {domain} to {host} are not authorized",
        f"The DMARC record asks for reports at {host}, outside the domain, but {why}. Receivers "
        "that check (RFC 9990 section 4, RFC 9991 section 5) ignore the address and send it "
        "nothing. The report service publishes the authorization record, or the address "
        "changes to one that takes the domain's reports.",
        evidence,
    )


def _unsure(domain: str, host: str, name: str, evidence: tuple[Evidence, ...]) -> Finding:
    """No authorization record, at a host that may share the record's organizational domain,
    where none is needed."""
    return Finding(
        Severity.NOTE,
        f"DMARC reports for {domain} to {host} may not be authorized",
        f"{name} publishes no v=DMARC1 record. That is needed only if {host} is in another "
        f"organizational domain than {domain} (RFC 9990 section 4), and this map does not "
        "work out organizational domains. If they are separate, receivers send the address "
        "nothing.",
        evidence,
    )


def _several(ctx: Context, name: str, record_name: str, records: list[str]) -> Finding:
    """More than one record at the name: a receiver applies none, so no report address in them
    is used and none is credited."""
    return Finding(
        Severity.RISK,
        f"{name} publishes {len(records)} {record_name} records",
        f"A receiver that finds more than one {record_name} record at a name uses none of them, "
        "so the report addresses in them receive nothing and none is credited here. Publish "
        "one record.",
        tuple(Evidence(name, "TXT", r, ctx.checked_at) for r in records),
    )


def _ignored(ctx: Context, name: str, record_name: str, records: list[str]) -> Finding:
    """A record that reads as a DMARC or TLS-RPT record only when its version is read without
    regard to case or spaces: receivers ignore it, so its report addresses receive nothing."""
    exact = "v=DMARC1" if record_name == "DMARC" else "v=TLSRPTv1"
    rule = "RFC 9989 section 4.7" if record_name == "DMARC" else "RFC 8460 section 3"
    return Finding(
        Severity.RISK,
        f"{name} publishes a {record_name} record receivers ignore",
        f"Its version is not written exactly as {exact}, and the version is case sensitive "
        f"({rule}), so receivers ignore the whole record and none of its report addresses is "
        f"credited here. Write the version as {exact}.",
        tuple(Evidence(name, "TXT", r, ctx.checked_at) for r in records),
    )
