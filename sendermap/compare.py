"""What changed between two maps of one domain: an earlier map saved with --json, and today's.

Both maps come in as their `sendermap/1` JSON, so a file written by an older release reads as well
as today's: every field is read with a default, and a field the earlier map lacks is taken as
not recorded, never as empty.

The hard part is telling "gone" from "not checked this time". A service the earlier map found
through a source this run did not consult, or could not trust (the website turned off, the
subdomain search off or cut short, the certificate logs off, a DKIM selector the probe left
unasked, a lookup that failed at that name), is reported as not checked, never as gone. The same
holds the other way round: a service found through a source the earlier run did not check is new
to the map, not added. The maps' own `checked` records and gaps decide which is which.

Nothing here does any I/O.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from .model import SCHEMA, CtStatus, GapKind, Kind, Severity, Tier

Map = Mapping[str, Any]

_WEB_KINDS = frozenset({Kind.WEBSITE.value, Kind.WEBSITE_MENTION.value, Kind.SUBPROCESSOR.value})
_CT_KINDS = frozenset({Kind.CT_CNAME.value, Kind.CT_ADDRESS.value})
_DKIM_KINDS = frozenset(
    {
        Kind.DKIM_CNAME.value,
        Kind.DKIM_NAME.value,
        Kind.DKIM_REVOKED.value,
        Kind.DKIM_DANGLING.value,
    }
)
_LABEL_KINDS = frozenset({Kind.RETURN_PATH.value, Kind.TRACKING.value, Kind.AUTODISCOVER.value})
# The gap kinds that leave a kind of claim unchecked at a name, and the record named for it.
_GAP_KINDS: dict[str, tuple[frozenset[str], str]] = {
    Kind.MX.value: (frozenset({GapKind.MX}), "MX"),
    Kind.SUBDOMAIN_MAILBOX.value: (frozenset({GapKind.MX}), "MX"),
    Kind.SUBDOMAIN_MX.value: (frozenset({GapKind.MX}), "MX"),
    Kind.MX_ADDRESS.value: (frozenset({GapKind.MX, GapKind.NETWORKS}), "MX"),
    Kind.MTA_STS.value: (frozenset({GapKind.MTA_STS}), "MTA-STS"),
    Kind.SPF_INCLUDE.value: (frozenset({GapKind.SPF}), "SPF"),
    Kind.SPF_NETWORK.value: (frozenset({GapKind.SPF, GapKind.NETWORKS}), "SPF"),
    Kind.SPF_EVALUATED.value: (frozenset({GapKind.SPF, GapKind.PUBLISHED_RANGES}), "SPF"),
    Kind.TOKEN.value: (frozenset({GapKind.TOKENS}), "verification tokens"),
    Kind.DELEGATION.value: (frozenset({GapKind.SUBDOMAINS}), "NS"),
    Kind.DMARC_REPORTS.value: (frozenset({GapKind.REPORTS}), "DMARC"),
    Kind.TLSRPT_REPORTS.value: (frozenset({GapKind.REPORTS}), "TLS reporting"),
}
# A gap's kind read from what it asked, for maps written before gaps carried a kind.
_KIND_BY_ASKED = (
    ("the website", GapKind.WEBSITE),
    ("the subprocessor page", GapKind.PAGE),
    ("certificate", GapKind.CERTIFICATE_LOG),
    ("name from certificate logs", GapKind.CERTIFICATE_LOG),
    ("sending subdomains", GapKind.SUBDOMAINS),
    ("dkim", GapKind.DKIM),
    ("wildcard check: txt", GapKind.DKIM),
    ("bounce and tracking", GapKind.LABELS),
    ("wildcard check: cname", GapKind.LABELS),
    ("spf", GapKind.SPF),
    ("mail servers", GapKind.MX),
    ("mta-sts", GapKind.MTA_STS),
    ("verification tokens", GapKind.TOKENS),
)
_CT_READ = frozenset({CtStatus.READ.value, CtStatus.CACHED.value})
_FIX = frozenset({Severity.RISK.value, Severity.WARNING.value})
_WEBSITE = "the website"
_SUBDOMAINS = "sending subdomains"
_CERTIFICATE_LOGS = "the certificate logs (--ct)"


# ---------------------------------------------------------------- the result


@dataclass(frozen=True, slots=True)
class ServiceChange:
    """A service added, gone, new to the map or not checked this time: its tier in the map that
    has it (None for a service that only receives reports), the names it was found at, and the
    sources the other run did not check that make it new to the map or not checked."""

    service: str
    tier: str | None
    where: tuple[str, ...]
    not_checked: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TierChange:
    """A service in both maps whose tier moved, and the sources that explain the move because
    one run did not check them: this run's, when the tier went down; the earlier run's, when it
    went up."""

    service: str
    old: str | None
    new: str | None
    not_checked: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NameChange:
    """A service in both maps found at a name in one map only. `change` is "added", "gone",
    "new to the map" or "not checked"."""

    service: str
    where: str
    change: str
    not_checked: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FindingChange:
    """A risk or warning in one map only, keyed by its severity and title."""

    severity: str
    title: str
    not_checked: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ServiceChanges:
    added: tuple[ServiceChange, ...] = ()
    new_to_map: tuple[ServiceChange, ...] = ()
    gone: tuple[ServiceChange, ...] = ()
    not_checked: tuple[ServiceChange, ...] = ()
    tier_changed: tuple[TierChange, ...] = ()
    names: tuple[NameChange, ...] = ()


@dataclass(frozen=True, slots=True)
class FindingChanges:
    new: tuple[FindingChange, ...] = ()
    new_to_map: tuple[FindingChange, ...] = ()
    cleared: tuple[FindingChange, ...] = ()
    not_checked: tuple[FindingChange, ...] = ()


@dataclass(frozen=True, slots=True)
class Changes:
    """What changed since the earlier map, made at `since` (its run's checked_at, or None when
    the file does not say). Items not checked this time are listed but are not changes."""

    since: str | None
    services: ServiceChanges = field(default_factory=ServiceChanges)
    findings: FindingChanges = field(default_factory=FindingChanges)

    @property
    def changed(self) -> bool:
        """True when anything both runs checked differs."""
        s, f = self.services, self.findings
        moved = any(n.change != "not checked" for n in s.names)
        found = (f.new, f.new_to_map, f.cleared)
        return any((s.added, s.new_to_map, s.gone, s.tier_changed, moved, *found))

    def to_dict(self) -> dict[str, Any]:
        """Plain JSON values, with `changed` beside the lists."""
        return {"since": self.since, "changed": self.changed} | {
            "services": asdict(self.services),
            "findings": asdict(self.findings),
        }


# ---------------------------------------------------------------- reading an earlier map


class NotAMapError(ValueError):
    """JSON that cannot be compared with today's map; the message says why in one clause."""


def earlier(data: object, domain: str) -> Map:
    """`data`, parsed from a --since file, if it is a sendermap/1 map of `domain`; otherwise
    NotAMapError saying why."""
    if not (
        isinstance(data, dict)
        and data.get("schema") == SCHEMA
        and isinstance(data.get("domain"), str)
        and isinstance(data.get("services"), list)
        and all(isinstance(s, dict) and isinstance(s.get("name"), str) for s in data["services"])
    ):
        raise NotAMapError(f"is not a {SCHEMA} map")
    if data["domain"].lower().rstrip(".") != domain:
        raise NotAMapError(f"is a map of {data['domain']}, not {domain}")
    return data


# ---------------------------------------------------------------- what one run checked


@dataclass(frozen=True, slots=True)
class _Gap:
    kind: str
    asked: str
    words: frozenset[str]


@dataclass(frozen=True, slots=True)
class _Run:
    """What one map shows of how it was made, read with defaults for fields it lacks."""

    domain: str
    names: frozenset[str]
    selectors: Mapping[str, frozenset[str]]
    skipped: Mapping[str, frozenset[str]]
    labels: Mapping[str, frozenset[str]]
    gaps: tuple[_Gap, ...]
    web_read: bool
    pages_read: bool
    ct_read: bool
    subdomains_searched: bool


def _run(data: Map) -> _Run:
    domain = str(data.get("domain", "")).lower()
    checked = [c for c in _list(data.get("checked")) if isinstance(c, dict) and c.get("where")]
    gaps = tuple(_gap(g) for g in _list(data.get("gaps")) if isinstance(g, dict))
    claims = [c for s in _services(data) for c in _claims(s)]
    names = {domain, *map(str, _list(data.get("subdomains_checked")))}
    names |= {str(c["where"]) for c in checked} | {str(c.get("where", "")) for c in claims}
    ct = _dict(data.get("ct"))
    return _Run(
        domain=domain,
        names=frozenset(n.lower() for n in names if n),
        selectors=_by_where(checked, "dkim_selectors"),
        skipped=_by_where(checked, "dkim_skipped"),
        labels=_by_where(checked, "labels"),
        gaps=gaps,
        web_read=not any(g.asked.startswith("the website") for g in gaps),
        pages_read=not any(g.kind == GapKind.PAGE for g in gaps),
        ct_read=ct.get("status") in _CT_READ or any(c.get("kind") in _CT_KINDS for c in claims),
        subdomains_searched=not any(g.kind == GapKind.SUBDOMAINS for g in gaps)
        and not any(g.asked.startswith("sending subdomains") for g in gaps),
    )


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _services(data: Map) -> list[dict[str, Any]]:
    return [s for s in _list(data.get("services")) if isinstance(s, dict) and s.get("name")]


def _claims(service: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [c for c in _list(service.get("claims")) if isinstance(c, dict)]


def _by_where(checked: list[dict[str, Any]], key: str) -> dict[str, frozenset[str]]:
    merged: dict[str, set[str]] = {}
    for record in checked:
        merged.setdefault(str(record["where"]).lower(), set()).update(
            map(str, _list(record.get(key)))
        )
    return {where: frozenset(values) for where, values in merged.items()}


def _gap(row: Mapping[str, Any]) -> _Gap:
    asked = str(row.get("asked", ""))
    kind = str(row.get("kind") or GapKind.OTHER)
    if kind == GapKind.OTHER:
        lowered = asked.lower()
        kind = next((k for start, k in _KIND_BY_ASKED if lowered.startswith(start)), kind)
    return _Gap(kind, asked, frozenset(_words(asked)))


def _words(text: str) -> Iterable[str]:
    """The names and selectors a gap's text mentions, lowercased, trimmed of punctuation."""
    for word in re.split(r"[\s,()]+", text.lower()):
        if trimmed := word.strip(".:;"):
            yield trimmed


# ---------------------------------------------------------------- was a record checked


def _where_of(name: str, names: Iterable[str]) -> str:
    """The longest of `names` that `name` is, or sits under; "" for a name outside them all."""
    name = name.lower().rstrip(".")
    under = [n for n in names if name == n or name.endswith(f".{n}")]
    return max(under, key=len, default="")


def _unchecked(claim: Mapping[str, Any], run: _Run, other: _Run) -> str | None:
    """The source `run` did not check, or could not trust, through which `other` found `claim`;
    None when `run` checked it, so its silence there counts."""
    kind = str(claim.get("kind", ""))
    where = str(claim.get("where", "")).lower()
    evidence = _dict(claim.get("evidence"))
    name = str(evidence.get("name", "")).lower().rstrip(".")
    if kind in _WEB_KINDS:
        return _unchecked_page(kind, run)
    if kind in _CT_KINDS and not run.ct_read:
        return _CERTIFICATE_LOGS
    if where and where != run.domain and where not in run.names:
        return _missing_name(run, other)
    return _unchecked_at(kind, where, name, str(evidence.get("rtype", "")), run)


def _unchecked_at(kind: str, where: str, name: str, rtype: str, run: _Run) -> str | None:
    """The record at a name `run` did look at, if its lookup there was left out or failed."""
    if kind in _DKIM_KINDS or "._domainkey." in name:
        return _unchecked_selector(name, run)
    if kind in _LABEL_KINDS:
        return _unchecked_label(name, where, run)
    if not kind:  # a finding's record: any failed lookup of that record at that name
        return _unchecked_record(name, rtype, run)
    kinds, record = _GAP_KINDS.get(kind, (frozenset(), ""))
    if any(g.kind in kinds and _touches(g, where, name, run) for g in run.gaps):
        return f"{record} at {where}"
    return None


def _unchecked_record(name: str, rtype: str, run: _Run) -> str | None:
    """A record of type `rtype` at `name` that a gap in `run` says went unanswered."""
    asked = {name, rtype.lower()}
    if name and any(g.kind != GapKind.OFF and asked <= g.words for g in run.gaps):
        return f"the {rtype} record at {name}"
    return None


def _unchecked_page(kind: str, run: _Run) -> str | None:
    """The website not read, or for a subprocessor claim, the subprocessor page not read."""
    if not run.web_read:
        return _WEBSITE
    if kind == Kind.SUBPROCESSOR and not run.pages_read:
        return "the subprocessor page"
    return None


def _missing_name(run: _Run, other: _Run) -> str | None:
    """Why `run` has nothing at a subdomain `other` found: its search was off or cut short, or
    the name came from certificate logs that only `other` read. None when it searched in full,
    so the name is gone."""
    if not run.subdomains_searched:
        return _SUBDOMAINS
    if other.ct_read and not run.ct_read:
        return _CERTIFICATE_LOGS
    return None


def _unchecked_selector(name: str, run: _Run) -> str | None:
    """A DKIM selector the probe left unasked, stopped early before, or failed to read."""
    selector, _, where = name.partition("._domainkey.")
    asked = run.selectors.get(where)
    if not selector or asked is None:  # a map that records nothing asked here says nothing
        return None
    failed = any(
        g.kind == GapKind.DKIM and f"_domainkey.{where}" in g.words and selector in g.words
        for g in run.gaps
    )
    if selector in run.skipped.get(where, ()) or selector not in asked or failed:
        return f"the DKIM selector {selector} at {where}"
    return None


def _unchecked_label(name: str, where: str, run: _Run) -> str | None:
    """A bounce, tracking or autodiscover CNAME label not asked, or whose lookup failed."""
    label = name.removesuffix(f".{where}")
    asked = run.labels.get(where)
    if not name.endswith(f".{where}") or "." in label or not asked:
        return None
    failed = any(g.kind == GapKind.LABELS and name in g.words for g in run.gaps)
    return f"the CNAME at {name}" if label not in asked or failed else None


def _touches(gap: _Gap, where: str, name: str, run: _Run) -> bool:
    """True when a gap is about this name, or about no one name under the domain at all, so it
    covers the whole check."""
    if where in gap.words or (name and name in gap.words):
        return True
    domain = run.domain
    return not any(w == domain or w.endswith(f".{domain}") for w in gap.words)


# ---------------------------------------------------------------- the comparison


def compare(old: Map, new: Map) -> Changes:
    """What changed from the earlier map `old` to today's map `new`, both as sendermap/1 JSON."""
    before, after = _run(old), _run(new)
    old_services = {s["name"]: s for s in _services(old)}
    new_services = {s["name"]: s for s in _services(new)}
    run = _dict(old.get("run"))
    since = run.get("checked_at")
    return Changes(
        since=str(since) if since else None,
        services=_service_changes(old_services, new_services, before, after),
        findings=_finding_changes(old, new, before, after),
    )


def _service_changes(
    old: Mapping[str, Mapping[str, Any]],
    new: Mapping[str, Mapping[str, Any]],
    before: _Run,
    after: _Run,
) -> ServiceChanges:
    added: list[ServiceChange] = []
    new_to_map: list[ServiceChange] = []
    gone: list[ServiceChange] = []
    not_checked: list[ServiceChange] = []
    for name in sorted(new.keys() - old.keys()):
        change = _change(new[name], run=before, other=after)
        (new_to_map if change.not_checked else added).append(change)
    for name in sorted(old.keys() - new.keys()):
        change = _change(old[name], run=after, other=before)
        (not_checked if change.not_checked else gone).append(change)
    both = sorted(old.keys() & new.keys())
    tiers = [t for n in both if (t := _tier_change(old[n], new[n], before, after))]
    names = [c for n in both for c in _name_changes(old[n], new[n], before, after)]
    return ServiceChanges(
        tuple(added),
        tuple(new_to_map),
        tuple(gone),
        tuple(not_checked),
        tuple(tiers),
        tuple(names),
    )


def _change(service: Mapping[str, Any], *, run: _Run, other: _Run) -> ServiceChange:
    """A service in `other` only, with the sources `run` did not check that found it."""
    claims = _claims(service)
    where = tuple(sorted({str(c.get("where", "")) for c in claims} - {""}))
    return ServiceChange(service["name"], _tier(service), where, _reasons(claims, run, other))


def _reasons(claims: Iterable[Mapping[str, Any]], run: _Run, other: _Run) -> tuple[str, ...]:
    return tuple(dict.fromkeys(r for c in claims if (r := _unchecked(c, run, other))))


def _tier(service: Mapping[str, Any]) -> str | None:
    tier = service.get("tier")
    return str(tier) if tier else None


def _rank(tier: str | None) -> int:
    """A tier's strength, strongest 0; a reporting service, or a tier not known, last."""
    names = [t.value for t in Tier]
    return names.index(tier) if tier in names else len(names)


def _tier_change(
    old: Mapping[str, Any], new: Mapping[str, Any], before: _Run, after: _Run
) -> TierChange | None:
    """A tier that moved, with the claims behind the stronger tier that the run without it did
    not check."""
    was, now = _tier(old), _tier(new)
    if was == now:
        return None
    if _rank(was) < _rank(now):  # weaker now: did this run miss what held it up?
        stronger = [c for c in _claims(old) if _rank(_claim_tier(c)) < _rank(now)]
        reasons = _reasons(stronger, after, before)
    else:
        stronger = [c for c in _claims(new) if _rank(_claim_tier(c)) < _rank(was)]
        reasons = _reasons(stronger, before, after)
    return TierChange(old["name"], was, now, reasons)


def _claim_tier(claim: Mapping[str, Any]) -> str | None:
    try:
        tier = Kind(str(claim.get("kind"))).tier
    except ValueError:  # a kind added after this release: no tier known
        return None
    return tier.value if tier else None


def _name_changes(
    old: Mapping[str, Any], new: Mapping[str, Any], before: _Run, after: _Run
) -> list[NameChange]:
    """The names a service in both maps was found at in one map only."""
    old_at = _claims_by_where(old)
    new_at = _claims_by_where(new)
    changes = []
    for where in sorted(new_at.keys() - old_at.keys()):
        reasons = _reasons(new_at[where], before, after)
        changes.append(
            NameChange(new["name"], where, "new to the map" if reasons else "added", reasons)
        )
    for where in sorted(old_at.keys() - new_at.keys()):
        reasons = _reasons(old_at[where], after, before)
        changes.append(
            NameChange(old["name"], where, "not checked" if reasons else "gone", reasons)
        )
    return sorted(changes, key=lambda c: c.where)


def _claims_by_where(service: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    at: dict[str, list[dict[str, Any]]] = {}
    for claim in _claims(service):
        if where := str(claim.get("where", "")):
            at.setdefault(where, []).append(claim)
    return at


def _finding_changes(old: Map, new: Map, before: _Run, after: _Run) -> FindingChanges:
    """Risks and warnings in one map only. One that cleared where this run did not check the
    records it rested on is not checked, not cleared; one that is new where the earlier run did
    not check them is new to the map."""
    was = _findings(old)
    now = _findings(new)
    names = before.names | after.names
    cleared: list[FindingChange] = []
    not_checked: list[FindingChange] = []
    for key in sorted(was.keys() - now.keys()):
        claims = [_as_claim(e, names) for e in was[key]]
        reasons = _reasons(claims, after, before)
        change = FindingChange(*key, reasons)
        (not_checked if reasons else cleared).append(change)
    fresh: list[FindingChange] = []
    new_to_map: list[FindingChange] = []
    for key in sorted(now.keys() - was.keys()):
        reasons = _reasons([_as_claim(e, names) for e in now[key]], before, after)
        (new_to_map if reasons else fresh).append(FindingChange(*key, reasons))
    return FindingChanges(tuple(fresh), tuple(new_to_map), tuple(cleared), tuple(not_checked))


def _findings(data: Map) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Each risk and warning by (severity, title), with its evidence."""
    found: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in _list(data.get("findings")):
        if isinstance(row, dict) and row.get("severity") in _FIX and row.get("title"):
            evidence = [e for e in _list(row.get("evidence")) if isinstance(e, dict)]
            found.setdefault((str(row["severity"]), str(row["title"])), []).extend(evidence)
    return found


def _as_claim(evidence: Mapping[str, Any], names: Iterable[str]) -> dict[str, Any]:
    """A finding's record read as a claim of no kind at the name it sits under, so the same
    test decides whether this run checked it. A page record counts as the website."""
    name = str(evidence.get("name", ""))
    kind = Kind.WEBSITE.value if evidence.get("rtype") == "page" else ""
    return {"kind": kind, "where": _where_of(name, names), "evidence": dict(evidence)}
