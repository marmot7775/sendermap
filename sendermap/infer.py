"""From claims to the map: group by service, rank by the strongest evidence."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import replace

from .catalog import Catalog, ReceivedThrough
from .dns import norm
from .model import Claim, Evidence, Kind, Role, Service, Tier


def services(claims: Iterable[Claim], catalog: Catalog, domain: str) -> tuple[Service, ...]:
    grouped: defaultdict[str, list[Claim]] = defaultdict(list)
    for claim in dict.fromkeys(claims):  # drop repeats, keep order
        grouped[claim.service].append(claim)
    found = (_service(name, cs, catalog, domain) for name, cs in grouped.items())
    return tuple(sorted(found, key=_order))


def _service(name: str, claims: list[Claim], catalog: Catalog, domain: str) -> Service:
    tiers = [tier for c in claims if (tier := c.kind.tier)]
    return Service(
        name=name,
        category=catalog.category(name),
        tier=min(tiers, key=lambda t: t.rank) if tiers else None,
        role=Role.SENDER if tiers else Role.REPORTING,
        claims=tuple(sorted(claims, key=lambda c: _strength(c, domain))),
    )


def _strength(claim: Claim, domain: str) -> tuple[int, bool, int]:
    """Strongest tier first; within a tier, evidence on the domain itself before a subdomain."""
    tier = claim.kind.tier
    return (tier.rank if tier else len(Tier), claim.where != domain, list(Kind).index(claim.kind))


def _order(service: Service) -> tuple[bool, int, str]:
    rank = service.tier.rank if service.tier else len(Tier)
    return (service.role is Role.REPORTING, rank, service.name.lower())


# The claims that show a service set up at a name, so the selector names it uses count there.
BACKING_KINDS = frozenset(
    {Kind.MX, Kind.SUBDOMAIN_MAILBOX, Kind.SPF_INCLUDE, Kind.SPF_NETWORK, Kind.DELEGATION}
)


def backed_selectors(claims: Iterable[Claim], catalog: Catalog) -> dict[str, Claim]:
    """{selector: the SPF, MX or NS delegation claim of a service the domain already shows}, so
    a generic selector name on that service's list counts as theirs, backed by that claim's
    record. The first service to claim a name keeps it. A backed only name is backed by its
    own vendor's claim alone (`Catalog.backs`)."""
    backed: dict[str, Claim] = {}
    for claim in claims:
        if claim.kind in BACKING_KINDS:
            for selector in sorted(catalog.backs(claim.service)):
                backed.setdefault(selector, claim)
    return backed


# The MX claim kinds a received_through rule moves to the mailbox service.
_MX_KINDS = frozenset({Kind.MX, Kind.SUBDOMAIN_MX, Kind.SUBDOMAIN_MAILBOX})


def received_through(claims: tuple[Claim, ...], catalog: Catalog, domain: str) -> tuple[Claim, ...]:
    """The claims with each MX claim on a shared host moved to the mailbox service that receives
    through it, where that service's own signal is at the same name: an Amazon SES inbound host
    with Amazon WorkMail's autodiscover CNAME beside it is WorkMail's mailbox. The signal's
    record supports the moved claim."""
    signals = {(c.service, c.kind, c.where): c.evidence for c in claims}
    return tuple(_moved(c, catalog.received_through, signals, domain) for c in claims)


def _moved(
    claim: Claim,
    rules: tuple[ReceivedThrough, ...],
    signals: dict[tuple[str, Kind, str], Evidence],
    domain: str,
) -> Claim:
    if claim.kind not in _MX_KINDS:
        return claim
    host = norm(claim.evidence.value.partition(" ")[2])
    for rule in rules:
        signal = signals.get((rule.vendor, Kind.AUTODISCOVER, claim.where))
        if claim.service == rule.through and host in rule.mx and signal is not None:
            kind = Kind.MX if claim.where == domain else Kind.SUBDOMAIN_MAILBOX
            return replace(claim, service=rule.vendor, kind=kind, supporting=(signal,))
    return claim
