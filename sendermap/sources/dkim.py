"""DKIM: the signing keys a domain publishes, and who holds them.

A selector name cannot be listed from DNS, only guessed, so this scans the names services are
known to use. A key reached through a CNAME into a service's zone is that service hosting it,
as strong as an SPF include. A key known only by its name is weaker: anyone can pick the name.

Two names are asked first: a name nobody publishes under _domainkey, and _domainkey itself.
When the zone answers no such name for the first, it denies names classically, and then no such
name at _domainkey means no selector exists under it (RFC 8020 section 2, RFC 4592 section
2.2.3), while an empty answer there means at least one does. A zone that answers empty for names
that do not exist (compact denial, RFC 9824) says nothing about existence by its answer code, so
the sweep runs as it would anyway.

Given the evidence the first phase found, the sweep runs evidence first (`plan`): the names of
every service SPF, MX, a CNAME or other evidence names, the names any domain is asked, and the
generic names go first. When every service the sending evidence names has a key after that, the
rest is not asked; otherwise it is, less the names of services that already have a key. Names
left unasked are recorded as skipped, with a gap, so the map never reads them as absent.

Names go out a wave at a time (`Asker`). Some DNS servers limit how fast they answer no such
name and drop the rest in silence, and each dropped question waits out its whole timeout. Once
DROP_THRESHOLD questions under one _domainkey have failed, the names not yet sent are left
unasked and recorded as a gap: nothing was learned about them, so they are never read as absent.

`sweep` is the same probe for a caller that reads the records itself: the answers as they came,
with the wildcard check, the _domainkey triage and the stop on a zone that drops questions.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

from ..catalog import Catalog
from ..dns import Answer, Lookups, Status
from ..model import (
    Absence,
    Checked,
    Claim,
    Denial,
    Evidence,
    Finding,
    Gap,
    GapKind,
    KeyPrint,
    Kind,
    Observed,
    Outcome,
    Read,
    Severity,
    Unknown,
)
from . import CANARY, Context, negative

# When _domainkey says no selector exists, the ranked names asked anyway, besides the backed ones,
# as a check on servers that answer no such name for a name with names below it (RFC 8020 s. 5).
CHECK_PROBES = 8
NO_SELECTORS = "no selectors exist"
# Selector names sent at once. A wave ends before the next begins, so a zone that starts
# dropping questions is noticed after one wave, not after the whole sweep.
WAVE = 32
# Failed lookups under one _domainkey after which the names not yet sent are left unasked.
# suckless.org, 2026-09-28: 60 names in one burst got 19 answers and 41 timeouts.
DROP_THRESHOLD = 5
# The key types RFC 6376 (rsa) and RFC 8463 (ed25519) define.
KEY_TYPES = frozenset({"rsa", "ed25519"})
FLAG_WORDS = {"y": "testing", "s": "strict"}
# Asked first on every domain, whatever its evidence: the two mailbox providers most domains use.
FIRST = ("google", "selector1", "selector2")
# The claims that show a service sends, or receives, the mail at a name: until each such service
# has a key there, the sweep runs to the end.
SENDING_KINDS = frozenset(
    {
        Kind.MX,
        Kind.SUBDOMAIN_MAILBOX,
        Kind.SPF_INCLUDE,
        Kind.SPF_NETWORK,
        Kind.DELEGATION,
        Kind.RETURN_PATH,
        Kind.TRACKING,
    }
)
# The claims a usable key at a selector makes.
KEYED_KINDS = frozenset({Kind.DKIM_CNAME, Kind.DKIM_NAME})


def fingerprint(p: str) -> str | None:
    """The first 16 hex characters of SHA-256 over a p= value's decoded bytes, or None when p= is
    empty or is not base64. Two records with one fingerprint publish the same key."""
    raw = _decoded(p)
    return hashlib.sha256(raw).hexdigest()[:16] if raw else None


def _decoded(p: str) -> bytes | None:
    try:
        return base64.b64decode("".join(p.split()), validate=True)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class Key:
    selector: str
    name: str
    record: str
    chain: tuple[str, ...]

    @property
    def tags(self) -> dict[str, str]:
        return tags(self.record)

    @property
    def revoked(self) -> bool:
        """An empty p= tag: the key was revoked on purpose (RFC 6376, section 3.6.1)."""
        return self.tags.get("p", "") == ""

    @property
    def algorithm(self) -> str:
        """The k= tag, lowercase; RSA when the record leaves it out (RFC 6376, section 3.6.1)."""
        return self.tags.get("k", "rsa").lower()

    @property
    def flags(self) -> frozenset[str]:
        """The t= flags: y for testing, s for strict (RFC 6376, section 3.6.1)."""
        return _listed(self.tags.get("t", ""))

    @property
    def hashes(self) -> frozenset[str]:
        """The h= hash algorithms; empty when the record leaves h= out, which allows all."""
        return _listed(self.tags.get("h", ""))

    @property
    def services(self) -> frozenset[str]:
        """The s= service types; * (all) when the record leaves s= out."""
        return _listed(self.tags.get("s", "*"))

    @property
    def raw(self) -> bytes | None:
        """The p= bytes, or None when p= is not base64."""
        return _decoded(self.tags.get("p", ""))

    @property
    def fingerprint(self) -> str | None:
        return fingerprint(self.tags.get("p", ""))

    @property
    def bits(self) -> int | None:
        """The key's size: for RSA, the length of the modulus read from the key itself; for
        Ed25519, 256, fixed by the type, when p= holds the 32 bytes the type needs. None when the
        key cannot be read."""
        raw = self.raw
        if raw is None:
            return None
        if self.algorithm == "ed25519":
            return 256 if len(raw) == 32 else None
        return _rsa_modulus_bits(raw) if self.algorithm == "rsa" else None

    def evidence(self, checked_at: datetime) -> Evidence:
        return Evidence(self.name, "TXT", self.described(), checked_at)

    def described(self) -> str:
        """The record with its key shortened to a prefix and its size, then where it led."""
        via = f" via {' -> '.join(self.chain)}" if self.chain else ""
        return f"{self.summary()}{via}"

    def summary(self) -> str:
        """The record's tags as published, with p= shortened to a prefix, the key size and its
        fingerprint, and the t= flags put in words."""
        parts = []
        for part in self.record.split(";"):
            key, sep, value = part.strip().partition("=")
            name = key.strip().lower()
            if sep and name == "p" and value.strip():
                size = f", {self.bits}-bit" if self.bits else ", could not read key size"
                fp = f", fp {self.fingerprint}" if self.fingerprint else ""
                parts.append(f"p={value.strip()[:12]}...{size}{fp}")
            elif (
                sep and name == "t" and (words := [FLAG_WORDS[f] for f in "ys" if f in self.flags])
            ):
                parts.append(f"{part.strip()} ({', '.join(words)})")
            elif part.strip():
                parts.append(part.strip())
        return "; ".join(parts)


def tags(record: str) -> dict[str, str]:
    """A DKIM record's tags by exact name, so ap= or rp= is never read as p=."""
    pairs = (part.partition("=") for part in record.split(";"))
    return {k.strip().lower(): v.strip() for k, sep, v in pairs if sep}


def is_key(record: str) -> bool:
    """Whether a TXT record is a DKIM key record: it has a p= tag, and when it begins with v=,
    the value is DKIM1. A record that begins with any other v= is discarded (RFC 6376, section
    3.6.1), so a DMARC record, with its own p=, is not a key."""
    first = record.split(";", 1)[0]
    key, sep, value = first.partition("=")
    if sep and key.strip() == "v" and value.strip() != "DKIM1":
        return False
    return "p" in tags(record)


def _listed(value: str) -> frozenset[str]:
    """A colon-separated tag value as a set of lowercase entries."""
    return frozenset(v.strip().lower() for v in value.split(":") if v.strip())


@dataclass(frozen=True, slots=True)
class Plan:
    """The sweep at one name in two waves. `first` is asked in full. `rest` is asked after it
    unless every service in `senders` has a key by then; a name in `owners` is left out when
    every service that uses it already has one. Both keep the sweep's order."""

    first: tuple[str, ...]
    rest: tuple[str, ...]
    senders: frozenset[str]
    owners: Mapping[str, frozenset[str]] = field(default_factory=dict)

    def then(self, keyed: Iterable[str]) -> tuple[str, ...]:
        """The names to ask after the first wave, once the services in `keyed` have a key."""
        have = frozenset(keyed)
        if self.senders and self.senders <= have:
            return ()
        return tuple(n for n in self.rest if not (o := self.owners.get(n)) or not o <= have)


def plan(
    catalog: Catalog,
    where: str,
    sweep: Iterable[str],
    evidence: Iterable[Claim],
    backed: Iterable[str] = (),
) -> Plan:
    """The sweep at `where` ordered by `evidence`, the claims found before DKIM.

    First: every name of each service any claim names, the `backed` names, FIRST, the generic
    names, and the names of services whose documented setup needs no SPF include or MX, whose key
    can be the only record they leave. The rest follows. `senders` is the services a sending or
    receiving claim at `where` names; with none, the plan never stops early. A name in a
    service's current documented setup is never left out for that service's key at another."""
    names = tuple(dict.fromkeys(s.lower() for s in sweep))
    claims = list(evidence)
    named = {c.service for c in claims}
    early = {s.lower() for s in backed} | set(FIRST) | catalog.generic_selectors
    early |= catalog.footprint_selectors
    for service in named:
        early |= catalog.selectors_of(service) | catalog.backs(service)
    senders = frozenset(c.service for c in claims if c.kind in SENDING_KINDS and c.where == where)
    current = catalog.current_selectors
    owners: dict[str, set[str]] = {}
    for rule in catalog.rules:
        for name in rule.shape.expand():
            owners.setdefault(name, set()).add(rule.vendor)
    return Plan(
        first=tuple(n for n in names if n in early),
        rest=tuple(n for n in names if n not in early),
        senders=senders,
        owners={
            n: frozenset(o)
            for n, o in owners.items()
            if n in names and n not in current and not catalog.is_generic(n)
        },
    )


@dataclass(slots=True)
class Asker:
    """Asks selector names under one _domainkey, a wave at a time, until the zone stops
    answering. A name left unasked gets a failed answer that was never sent and is listed in
    `unasked`, so it reads as not checked."""

    dns: Lookups
    base: str
    failed: int = 0
    unasked: set[str] = field(default_factory=set)

    @property
    def dropping(self) -> bool:
        return self.failed >= DROP_THRESHOLD

    async def ask(self, names: list[str]) -> list[Answer]:
        """One answer per name, in order."""
        answers: list[Answer] = []
        for start in range(0, len(names), WAVE):
            wave = names[start : start + WAVE]
            if self.dropping:
                self.unasked.update(wave)
                answers += [Answer(f"{s}.{self.base}", "TXT", Status.FAILED) for s in wave]
                continue
            got = await asyncio.gather(*(self.dns.txt(f"{s}.{self.base}") for s in wave))
            self.failed += sum(not a.answered for a in got)
            answers += got
        return answers


@dataclass(frozen=True, slots=True)
class Triage:
    """What is known before the sweep: the wildcard check, _domainkey itself, how the zone
    denies names, and, where _domainkey does not exist, the `check` names asked anyway with
    their answers. `found` is the first of those that exists against the zone's own denial."""

    canary: Answer
    node: Answer
    asker: Asker
    check: tuple[str, ...] = ()
    answers: tuple[Answer, ...] = ()

    @property
    def denial(self) -> Denial:
        return _denial(self.canary)

    @property
    def wildcard(self) -> bool:
        """Every name answers with a key, so a key at a selector says nothing."""
        return self.canary.ok and any(is_key(r) for r in self.canary.records)

    @property
    def denied(self) -> bool:
        """The zone denies names classically and says _domainkey does not exist."""
        return (
            self.denial is Denial.CLASSIC
            and self.node.status is Status.NXDOMAIN
            and not self.node.chain
        )

    @property
    def found(self) -> Answer | None:
        return next((a for a in self.answers if _exists(a)), None)

    @property
    def none_exist(self) -> bool:
        """No selector exists: _domainkey does not, and none of the names checked does."""
        return self.denied and self.found is None


async def triage(dns: Lookups, where: str, names: list[str], backed: Iterable[str]) -> Triage:
    """Ask the wildcard check and _domainkey, and the check names when _domainkey is denied."""
    base = f"_domainkey.{where}"
    canary, node = await asyncio.gather(dns.txt(f"{CANARY}.{base}"), dns.txt(base))
    asker = Asker(dns, base, failed=(not canary.answered) + (not node.answered))
    first = Triage(canary, node, asker)
    if first.wildcard or not first.denied:
        return first
    check = list(dict.fromkeys([*names[:CHECK_PROBES], *(s.lower() for s in backed)]))
    return Triage(canary, node, asker, tuple(check), tuple(await asker.ask(check)))


@dataclass(frozen=True, slots=True)
class Sweep:
    """One selector sweep's answers as they came. `answers` holds each name that was asked.
    `wildcard`: every name answers with a key, and nothing was asked. `none_exist`: the zone
    says _domainkey does not exist and the few names asked as a check agree, so the rest were
    not asked and hold no key. `unasked`: names left when the zone stopped answering, about
    which nothing is known."""

    where: str
    canary: Answer
    node: Answer
    answers: Mapping[str, Answer]
    wildcard: bool = False
    none_exist: bool = False
    unasked: tuple[str, ...] = ()

    @property
    def dropped(self) -> bool:
        """The zone stopped answering part way."""
        return bool(self.unasked)


async def sweep(
    dns: Lookups, where: str, selectors: Iterable[str], backed: Iterable[str] = ()
) -> Sweep:
    """Ask `selectors` under `where` the way `collect` does and return the answers unread.
    `backed` names are asked even where _domainkey is denied, as the check."""
    names = list(dict.fromkeys(s.lower() for s in selectors))
    first = await triage(dns, where, names, backed)
    if first.wildcard:
        return Sweep(where, first.canary, first.node, {}, wildcard=True)
    asked, answers = list(first.check), list(first.answers)
    if not first.none_exist:
        asked, answers = names, await first.asker.ask(names)
    unasked = first.asker.unasked
    return Sweep(
        where,
        first.canary,
        first.node,
        {n: a for n, a in zip(asked, answers, strict=True) if n not in unasked},
        none_exist=first.none_exist,
        unasked=tuple(n for n in asked if n in unasked),
    )


def _keyed(observed: Observed, where: str) -> set[str]:
    """The services a usable key at `where` is credited to."""
    return {c.service for c in observed.claims if c.kind in KEYED_KINDS and c.where == where}


async def collect(
    ctx: Context,
    where: str,
    selectors: Iterable[str],
    backed: Mapping[str, Claim],
    evidence: Iterable[Claim] | None = None,
) -> Observed:
    """Scan `selectors` under `where`. `backed` maps a selector to the SPF or MX claim of a
    service the domain already shows, whose own selector list has that name. With `evidence`,
    the claims found before DKIM, the sweep runs by `plan` and may stop early; without it every
    name is asked."""
    base = f"_domainkey.{where}"
    names = list(dict.fromkeys(s.lower() for s in selectors))
    first = await triage(ctx.dns, where, names, backed)
    canary, node, denial, asker = first.canary, first.node, first.denial, first.asker
    if first.wildcard:
        wildcard = Finding(
            Severity.NOTE,
            f"Every name under {base} answers with a key",
            "A wildcard record makes every selector look published, so keys there say nothing "
            "about which services sign for the domain.",
            (Evidence(f"*.{base}", "TXT", canary.records[0], ctx.checked_at),),
        )
        read = Read(
            "dkim",
            where,
            Outcome.UNREADABLE,
            wildcard.evidence,
            reason=f"every name under {base} answers with a key (a wildcard)",
        )
        return Observed(
            findings=(wildcard,), checked=(Checked(where, denial=denial),), reads=(read,)
        )

    def scan(asked: list[str], answers: list[Answer]) -> Observed:
        return _scan(ctx, where, asked, answers, backed=backed, canary=canary, asker=asker)

    contradicted = Observed()
    if first.none_exist:
        check = list(first.check)
        happened = (
            f"{NO_SELECTORS}: {base} does not exist, so the {len(names)}-name sweep was "
            f"skipped; the {len(check)} names its MX, SPF and delegations point to were "
            "asked as a check, and none exists (RFC 8020 section 5)"
        )
        denied = (negative(node, ctx.checked_at), negative(canary, ctx.checked_at))
        absence = Absence(f"DKIM keys at {where}", happened, denied)
        return scan(check, list(first.answers)) + Observed(absences=(absence,))
    if first.found is not None:
        contradicted = Observed(findings=(_denied_node(ctx, base, node, first.found),))
    if evidence is None:
        sweep, answers, stopped = names, await asker.ask(names), Observed()
    else:
        order = plan(ctx.catalog, where, names, evidence, backed)
        sweep, answers = list(order.first), await asker.ask(list(order.first))
        then = list(order.then(_keyed(scan(sweep, answers), where)))
        sweep, answers = _in_sweep_order(names, sweep + then, answers + await asker.ask(then))
        skipped = tuple(n for n in names if n not in set(sweep))
        stopped = _stopped(where, len(names), skipped, every=bool(order.rest) and not then)
    observed = scan(sweep, answers) + contradicted + stopped
    if (
        denial is Denial.CLASSIC
        and node.status is Status.NOANSWER
        and not asker.unasked
        and all(a.status is Status.NXDOMAIN and not a.chain for a in answers)
    ):
        happened = f"selectors exist but none of the {len(sweep)} names asked is one"
        absence = Absence(f"DKIM keys at {where}", happened, (negative(node, ctx.checked_at),))
        observed += Observed(absences=(absence,))
    return observed


def _in_sweep_order(
    names: list[str], asked: list[str], answers: list[Answer]
) -> tuple[list[str], list[Answer]]:
    """The names asked and their answers in the order the full sweep asks them, so a map reads
    the same whichever order the early stop asked in."""
    place = {name: i for i, name in enumerate(names)}
    pairs = sorted(zip(asked, answers, strict=True), key=lambda p: place.get(p[0], len(names)))
    return [name for name, _ in pairs], [answer for _, answer in pairs]


def _stopped(where: str, total: int, skipped: tuple[str, ...], *, every: bool) -> Observed:
    """The names the early stop left unasked: listed as skipped, with a gap, since a name not
    asked says nothing about a key there. `every` is True when the whole rest of the sweep was
    left, False when only the names of services that already had a key were."""
    if not skipped:
        return Observed()
    why = (
        f"every service the SPF, MX and CNAMEs at {where} name had a key, so the probe stopped"
        if every
        else "the services that use them already had a key"
    )
    happened = f"{len(skipped)} of {total} not asked: {why}"
    gap = Gap(f"DKIM selectors at {where}", happened, GapKind.DKIM_STOPPED, len(skipped))
    return Observed(gaps=(gap,), checked=(Checked(where, dkim_skipped=skipped),))


def _denied_node(ctx: Context, base: str, node: Answer, found: Answer) -> Finding:
    """The zone says `base` does not exist while a name below it does: an empty non-terminal
    answered NXDOMAIN, against RFC 8020. Every selector is still asked, so nothing is unchecked,
    but a resolver that trusts the answer stops there."""
    what = "a key" if any(is_key(r) for r in found.records) else "a record"
    return Finding(
        Severity.NOTE,
        f"DNS says {base} does not exist, but {what} sits under it",
        f"The domain's DNS servers answer no such name for {base}, yet {found.name} has {what}. "
        "Under RFC 8020 a no-such-name answer covers every name below it, so a resolver that "
        "applies the rule can fail to find the domain's DKIM keys. Most resolvers still look "
        "them up; the fault is in the DNS host and is theirs to fix. Every selector was asked.",
        (negative(node, ctx.checked_at), *_evidence(ctx, found)),
    )


def _evidence(ctx: Context, answer: Answer) -> tuple[Evidence, ...]:
    return tuple(Evidence(answer.name, "TXT", r, ctx.checked_at) for r in answer.records)


def _denial(canary: Answer) -> Denial:
    """How the zone answers for a name that does not exist, read from the wildcard check."""
    if canary.ok:
        return Denial.WILDCARD
    if canary.status is Status.NXDOMAIN:
        return Denial.CLASSIC
    if canary.status is Status.NOANSWER:
        return Denial.NONE_BY_RCODE
    return Denial.UNKNOWN


def _exists(answer: Answer) -> bool:
    """Whether an answer shows its name exists: records, an empty answer, or a CNAME there."""
    return answer.ok or answer.status is Status.NOANSWER or bool(answer.chain)


def _scan(
    ctx: Context,
    where: str,
    names: list[str],
    answers: list[Answer],
    *,
    backed: Mapping[str, Claim],
    canary: Answer,
    asker: Asker,
) -> Observed:
    """What the answers for `names` show, with a gap for those that failed and one for those
    left unasked when the zone stopped answering."""
    echo = frozenset(canary.records) if canary.ok else None
    observed = Observed()
    failed: list[str] = []
    unasked = [n for n in names if n in asker.unasked]
    for selector, answer in zip(names, answers, strict=True):
        if answer.answered:
            observed += _read(ctx, where, selector, answer, backed=backed.get(selector), echo=echo)
        elif selector not in asker.unasked:
            failed.append(selector)
        why = NOT_ASKED if selector in asker.unasked else ""
        if read := _setup_read(ctx, where, selector, answer, echo, why=why):
            observed += Observed(reads=(read,))
    gaps: list[Gap] = []
    if not canary.answered:
        gaps.append(
            Gap(
                f"wildcard check: TXT at {canary.name}",
                f"{canary.status.value}, so a wildcard key was not ruled out for the selectors",
                GapKind.DKIM,
                1,
            )
        )
    if failed:
        base = f"_domainkey.{where}"
        asked = f"DKIM keys: TXT at {len(failed)} selectors under {base} ({', '.join(failed)})"
        gaps.append(Gap(asked, "lookup failed", GapKind.DKIM, len(failed)))
    if unasked:
        asked = f"DKIM keys: TXT at {len(unasked)} selectors under _domainkey.{where}"
        happened = (
            f"not asked: {asker.failed} lookups under _domainkey.{where} failed, so its DNS "
            "servers had stopped answering and the rest of the sweep was left"
        )
        gaps.append(Gap(asked, happened, GapKind.DKIM, len(unasked)))
    probed = tuple(n for n in names if n not in asker.unasked)
    checked = Checked(where, probed, denial=_denial(canary))
    return observed + Observed(gaps=tuple(gaps), checked=(checked,))


# Why a name the sweep never sent reads as not checked.
NOT_ASKED = "not asked: the domain's DNS servers had stopped answering"


def _setup_read(
    ctx: Context,
    where: str,
    selector: str,
    answer: Answer,
    echo: frozenset[str] | None,
    *,
    why: str = "",
) -> Read | None:
    """One selector's answer as a setup reads it, when it holds no usable key: nothing there, a
    failed lookup, or a broken record (a dangling CNAME, no p= tag, or an empty p=). A usable key
    is read from its claim instead, and a wildcard's echo says nothing."""
    if not answer.answered:
        reason = why or answer.status.value
        return Read("dkim", where, Outcome.FAILED, name=selector, reason=reason)
    if answer.dangling:
        evidence = Evidence(answer.name, "CNAME", " -> ".join(answer.chain), ctx.checked_at)
        return Read("dkim", where, Outcome.BROKEN, (evidence,), name=selector)
    if not answer.records:
        return Read("dkim", where, Outcome.NONE, (negative(answer, ctx.checked_at),), selector)
    if frozenset(answer.records) == echo:
        return None
    record = next((r for r in answer.records if is_key(r)), None)
    if record is not None and tags(record)["p"]:
        return None
    if record is None:
        shown = tuple(Evidence(answer.name, "TXT", r, ctx.checked_at) for r in answer.records)
    else:
        shown = (Key(selector, answer.name, record, answer.chain).evidence(ctx.checked_at),)
    return Read("dkim", where, Outcome.BROKEN, shown, name=selector)


def _read(
    ctx: Context,
    where: str,
    selector: str,
    answer: Answer,
    *,
    backed: Claim | None,
    echo: frozenset[str] | None,
) -> Observed:
    """What one selector's answer shows. `echo` is what a wildcard answers, if anything. A key
    credited through `backed` carries that claim's record as well as its own."""
    if answer.dangling:
        claims, finding = _dangling(ctx, where, selector, answer)
        return Observed(tuple(claims), findings=(finding,))
    if not answer.records or frozenset(answer.records) == echo:
        return Observed()  # nothing here, or a wildcard's answer that is not a key
    record = next((r for r in answer.records if is_key(r)), None)
    if record is None:
        return Observed(findings=(_malformed(ctx, where, selector, answer),))
    key = Key(selector, answer.name, record, answer.chain)
    evidence = key.evidence(ctx.checked_at)
    service = ctx.catalog.dkim_key(selector, key.chain, backed.service if backed else None)
    by_cname = service is not None and ctx.catalog.dkim_cname(key.chain) == service
    via = (backed.evidence,) if backed and not by_cname and service == backed.service else ()
    if key.revoked:
        claim = Claim(service, Kind.DKIM_REVOKED, where, evidence, via) if service else None
        return Observed((claim,) if claim else ())
    if service:
        kind = Kind.DKIM_CNAME if by_cname else Kind.DKIM_NAME
        found = Observed(claims=(Claim(service, kind, where, evidence, via),))
    else:
        # A key behind a CNAME no service's pattern matches is listed with where it is served.
        value = f"{selector} via {' -> '.join(key.chain)}" if key.chain else selector
        found = Observed(unknowns=(Unknown("DKIM key", value, where, evidence),))
    if key.algorithm == "rsa" and key.bits is not None and key.bits <= 1024:
        found += Observed(findings=(_short_key(selector, where, key.bits, evidence),))
    if fp := key.fingerprint:
        found += Observed(keys=(KeyPrint(selector, where, fp, evidence),))
    return found + Observed(findings=_flagged(key, where, evidence))


def _flagged(key: Key, where: str, evidence: Evidence) -> tuple[Finding, ...]:
    """What the key's t=, h=, s= and k= tags, and its p= length for Ed25519, mean for mail."""
    the = f"The {key.selector} key at {where}"
    findings = []
    if "y" in key.flags:
        findings.append(
            Finding(
                Severity.WARNING,
                f"{the} is in testing mode",
                "t=y tells verifiers to treat mail signed with it like unsigned mail (RFC 6376 "
                "section 3.6.1), so the key adds nothing until the flag is removed.",
                (evidence,),
            )
        )
    if key.hashes == {"sha1"}:
        findings.append(
            Finding(
                Severity.RISK,
                f"{the} allows SHA-1 only",
                "h=sha1 limits the key to rsa-sha1, which RFC 8301 (section 3.1) says is not to be "
                "used for signing or verifying, so verifiers that follow it accept no signature "
                "made with this key. Remove h= or list sha256.",
                (evidence,),
            )
        )
    if not key.services & {"email", "*"}:
        findings.append(
            Finding(
                Severity.WARNING,
                f"{the} is not for email",
                f"s={key.tags.get('s', '')} lists neither email nor *, so verifiers ignore the "
                "record for email (RFC 6376 section 3.6.1).",
                (evidence,),
            )
        )
    if key.algorithm not in KEY_TYPES:
        findings.append(
            Finding(
                Severity.WARNING,
                f"{the} has an unknown key type, k={key.algorithm}",
                "DKIM defines rsa (RFC 6376) and ed25519 (RFC 8463). A verifier cannot use a key "
                "of any other type, so the record cannot be used.",
                (evidence,),
            )
        )
    elif key.algorithm == "ed25519" and len(raw := key.raw or b"") != 32:
        decoded = f"decodes to {len(raw)} bytes" if key.raw is not None else "is not base64"
        findings.append(
            Finding(
                Severity.WARNING,
                f"{the} is a malformed Ed25519 key",
                "An Ed25519 public key is 32 bytes, published in p= as is (RFC 8463), and this p= "
                f"{decoded}. Verifiers cannot use it, so mail signed with this selector fails "
                "DKIM.",
                (evidence,),
            )
        )
    return tuple(findings)


def same_keys(keys: Iterable[KeyPrint]) -> tuple[Finding, ...]:
    """A note for each key published at more than one selector in the map, in the order the keys
    were first seen, carrying each selector's record."""
    groups: dict[str, list[KeyPrint]] = {}
    for key in keys:
        seen = groups.setdefault(key.fingerprint, [])
        if key.evidence.name not in {k.evidence.name for k in seen}:
            seen.append(key)
    return tuple(_same_key(group) for group in groups.values() if len(group) > 1)


def _same_key(group: list[KeyPrint]) -> Finding:
    wheres = {k.where for k in group}
    if len(wheres) == 1:
        title = f"The {_joined([k.selector for k in group])} keys at {group[0].where}"
    else:
        title = _joined([f"the {k.selector} key at {k.where}" for k in group])
        title = title[0].upper() + title[1:]
    return Finding(
        Severity.NOTE,
        f"{title} are the same key",
        f"They publish one public key, fp {group[0].fingerprint}, so one private key signs for "
        "all of them, and replacing the key at one selector leaves it live at the others.",
        tuple(k.evidence for k in group),
    )


def _joined(items: list[str]) -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _malformed(ctx: Context, where: str, selector: str, answer: Answer) -> Finding:
    evidence = _evidence(ctx, answer)
    if version := next((tags(r)["v"] for r in answer.records if "p" in tags(r)), None):
        return Finding(
            Severity.WARNING,
            f"The {selector} DKIM record at {where} is not a DKIM1 record",
            f"It begins with v={version}, and verifiers discard a key record whose v= is "
            "anything but DKIM1 (RFC 6376 section 3.6.1), so it is not a key and mail signed "
            "with this selector fails DKIM.",
            evidence,
        )
    return Finding(
        Severity.WARNING,
        f"The {selector} DKIM record at {where} has no p= tag",
        "RFC 6376 (section 3.6.1) requires p=. Without it the record is malformed, not a key, so "
        "mail signed with this selector fails DKIM. A revoked key is different: it keeps p= and "
        "leaves it empty.",
        evidence,
    )


# The title of a short-key finding, so a view can say several at one name once.
SHORT_KEY_TITLE = re.compile(r"^The (\S+) key at (\S+) is (\d+)-bit$")


def _short_key(selector: str, where: str, bits: int, evidence: Evidence) -> Finding:
    title = f"The {selector} key at {where} is {bits}-bit"
    if bits < 1024:
        detail = (
            "RFC 8301 (section 3.2) requires RSA signing keys of at least 1024 bits, and this one "
            "is smaller. Rotate to 2048-bit."
        )
        return Finding(Severity.RISK, title, detail, (evidence,))
    detail = "Some receivers already treat 1024-bit RSA keys as weak. Rotate to 2048-bit."
    return Finding(Severity.WARNING, title, detail, (evidence,))


# DER tags in an RSA public key.
_SEQUENCE, _INTEGER, _BIT_STRING = 0x30, 0x02, 0x03


def _rsa_modulus_bits(der: bytes) -> int | None:
    """The bit length of the RSA modulus in a SubjectPublicKeyInfo, the form RFC 6376 asks for,
    or in a bare RSAPublicKey, which some senders publish instead. None when it does not parse."""
    try:
        tag, body, rest = _tlv(der)
        if tag != _SEQUENCE or rest:
            return None
        tag, value, after = _tlv(body)
        if tag == _SEQUENCE:  # SubjectPublicKeyInfo: the algorithm, then the key in a BIT STRING
            tag, wrapped, extra = _tlv(after)
            if tag != _BIT_STRING or extra or wrapped[:1] != b"\x00":
                return None
            tag, body, rest = _tlv(wrapped[1:])
            if tag != _SEQUENCE or rest:
                return None
            tag, value, after = _tlv(body)
        exponent_tag, _, tail = _tlv(after)
    except ValueError:
        return None
    if tag != _INTEGER or exponent_tag != _INTEGER or tail:
        return None
    return int.from_bytes(value).bit_length() or None


def _tlv(data: bytes) -> tuple[int, bytes, bytes]:
    """One DER element: its tag, its value, and the bytes after it. ValueError if cut short."""
    if len(data) < 2:
        raise ValueError("truncated")
    tag, length, start = data[0], data[1], 2
    if length & 0x80:
        size = length & 0x7F
        if not 0 < size <= 4 or len(data) < 2 + size:
            raise ValueError("bad length")
        length, start = int.from_bytes(data[2 : 2 + size]), 2 + size
    if start + length > len(data):
        raise ValueError("truncated")
    return tag, data[start : start + length], data[start + length :]


def _dangling(
    ctx: Context, where: str, selector: str, answer: Answer
) -> tuple[list[Claim], Finding]:
    target = answer.target or ""
    evidence = Evidence(answer.name, "CNAME", " -> ".join(answer.chain), ctx.checked_at)
    service = ctx.catalog.dkim_cname(answer.chain)
    claims = [Claim(service, Kind.DKIM_DANGLING, where, evidence)] if service else []
    finding = Finding(
        Severity.RISK,
        f"The {selector} DKIM record points at a name that does not exist",
        f"{answer.name} is an alias for {target}, which has no record. If whoever controls that "
        "name publishes a key there, mail they sign passes DKIM as this domain. Remove the alias "
        "if the service is no longer used.",
        (evidence,),
    )
    return claims, finding
