"""DNS lookups: one small interface, two ways to answer it, and a cache in front.

Every lookup returns an Answer, never raises. A failed lookup is a status of its own, so a source
can tell "no record here" from "we could not find out" and say only what it actually learned.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import ClassVar, Protocol

import dns.asyncresolver
import dns.exception
import dns.message
import dns.name
import dns.rdata
import dns.rdatatype
import dns.resolver
import httpx
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.TXT import TXT


class Status(StrEnum):
    OK = "ok"
    NXDOMAIN = "no such name"
    NOANSWER = "no record of this type"
    FAILED = "lookup failed"


@dataclass(frozen=True, slots=True)
class Answer:
    """One question's answer. A record set has no order (RFC 2181 section 5) and a resolver
    returns it in any, so `records` is sorted here, at the boundary, and the same set reads the
    same from every resolver. `chain` keeps its order, since hops are a sequence."""

    name: str
    rtype: str
    status: Status
    records: tuple[str, ...] = ()
    chain: tuple[str, ...] = ()  # the CNAME hops the name led through, in order
    # A failed lookup the domain's own servers caused: the resolver reached them and they
    # refused or failed (SERVFAIL), as against no answer in time or a network error here.
    servfail: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "records", sort_records(self.rtype, self.records))

    @property
    def ok(self) -> bool:
        return self.status is Status.OK

    @property
    def answered(self) -> bool:
        """The server gave a definite answer, records or none."""
        return self.status is not Status.FAILED

    @property
    def target(self) -> str | None:
        """Where the name finally led, when it is an alias."""
        return self.chain[-1] if self.chain else None

    @property
    def dangling(self) -> bool:
        """An alias to a name that does not exist."""
        return self.status is Status.NXDOMAIN and bool(self.chain)


def sort_records(rtype: str, records: tuple[str, ...]) -> tuple[str, ...]:
    """MX by preference then host, everything else by text."""
    if rtype.upper() == "MX":
        return tuple(sorted(records, key=_mx_order))
    return tuple(sorted(records))


def _mx_order(record: str) -> tuple[int, str]:
    preference, _, host = record.partition(" ")
    # A record that is not "preference host" goes after every one that is, by its text.
    return (int(preference), host) if preference.isdigit() else (1 << 16, record)


class Resolver(Protocol):
    @property
    def name(self) -> str:
        """Which resolver answers, in words: `system`, `doh cloudflare` or `doh google`. Two
        resolvers can disagree, so a map says which one answered it."""
        ...

    async def query(self, name: str, rtype: str) -> Answer: ...


def norm(name: str) -> str:
    return name.strip().lower().rstrip(".")


# ---------------------------------------------------------------- dnspython


class SystemResolver:
    """The machine's own resolver, through dnspython."""

    name = "system"

    def __init__(self, timeout: float = 4.0, nameservers: list[str] | None = None) -> None:
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = timeout
        if nameservers:
            self._resolver.nameservers = nameservers

    async def query(self, name: str, rtype: str) -> Answer:
        name = norm(name)
        try:
            result = await self._resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as e:
            return Answer(name, rtype, Status.NXDOMAIN, chain=_nx_chain(e, name))
        except dns.resolver.NoNameservers:  # every server answered SERVFAIL or REFUSED
            return Answer(name, rtype, Status.FAILED, servfail=True)
        except dns.exception.DNSException:
            return Answer(name, rtype, Status.FAILED)
        chain = _cname_chain(result.response, name)
        if result.rrset is None:
            return Answer(name, rtype, Status.NOANSWER, chain=chain)
        return Answer(name, rtype, Status.OK, tuple(_text(r) for r in result.rrset), chain)


def _text(rdata: dns.rdata.Rdata) -> str:
    if isinstance(rdata, TXT):  # one record's strings join into one value
        return "".join(s.decode("utf-8", errors="replace") for s in rdata.strings)
    if isinstance(rdata, MX):
        return f"{rdata.preference} {norm(str(rdata.exchange))}"
    return norm(str(rdata))


def _cname_chain(response: dns.message.Message, name: str) -> tuple[str, ...]:
    hops: list[str] = []
    current = name
    targets = {
        norm(str(rrset.name)): norm(str(rrset[0].target))
        for rrset in response.answer
        if rrset.rdtype == dns.rdatatype.CNAME
    }
    while current in targets and len(hops) < 16:
        current = targets[current]
        hops.append(current)
    return tuple(hops)


def _nx_chain(error: dns.resolver.NXDOMAIN, name: str) -> tuple[str, ...]:
    # The responses that ended in NXDOMAIN still carry the CNAMEs that led there.
    responses: dict[dns.name.Name, dns.message.Message] = error.responses()  # type: ignore[no-untyped-call]
    for response in responses.values():
        chain = _cname_chain(response, name)
        if chain:
            return chain
    return ()


# ---------------------------------------------------------------- DNS over HTTPS


class DohResolver:
    """Cloudflare's or Google's JSON API, for machines whose resolver cannot be trusted. Give it
    its own client from `doh_client`."""

    CLOUDFLARE = "https://cloudflare-dns.com/dns-query"
    GOOGLE = "https://dns.google/resolve"
    NAMES: ClassVar[dict[str, str]] = {CLOUDFLARE: "doh cloudflare", GOOGLE: "doh google"}

    def __init__(self, client: httpx.AsyncClient, endpoint: str = CLOUDFLARE) -> None:
        self._client = client
        self._endpoint = endpoint
        self.name = self.NAMES.get(endpoint) or f"doh {httpx.URL(endpoint).host}"

    async def query(self, name: str, rtype: str) -> Answer:
        name = norm(name)
        try:
            response = await self._client.get(
                self._endpoint,
                params={"name": name, "type": rtype},
                headers={"accept": "application/dns-json"},
            )
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, json.JSONDecodeError):
            return Answer(name, rtype, Status.FAILED)
        return parse_doh(name, rtype, body)


def doh_client() -> httpx.AsyncClient:
    """A client for DohResolver alone: a map asks hundreds of questions in a burst, and through
    one endpoint at httpx's defaults (a 5 second timeout, connections without limit) about a
    third of them time out and read as lookup failed. Eight connections and 30 seconds answer
    them all."""
    return httpx.AsyncClient(timeout=30, limits=httpx.Limits(max_connections=8))


_DOH_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}


def parse_doh(name: str, rtype: str, body: dict[str, object]) -> Answer:
    rows = [r for r in body.get("Answer") or [] if isinstance(r, dict)]  # type: ignore[attr-defined]
    chain = tuple(norm(str(r["data"])) for r in rows if r.get("type") == 5)
    want = _DOH_TYPES.get(rtype)
    records = tuple(_doh_text(rtype, str(r["data"])) for r in rows if r.get("type") == want)
    match body.get("Status"):
        case 0 if records:
            return Answer(name, rtype, Status.OK, records, chain)
        case 0:
            return Answer(name, rtype, Status.NOANSWER, chain=chain)
        case 3:
            return Answer(name, rtype, Status.NXDOMAIN, chain=chain)
        case 2:
            return Answer(name, rtype, Status.FAILED, servfail=True)
        case _:
            return Answer(name, rtype, Status.FAILED)


def _doh_text(rtype: str, data: str) -> str:
    if rtype == "TXT":  # '"part one" "part two"' -> 'part onepart two'
        parts = [p for p in data.split('"')[1::2]]
        return "".join(parts) if parts else data
    if rtype == "MX":
        preference, _, host = data.partition(" ")
        return f"{preference} {norm(host)}"
    return norm(data)


# ---------------------------------------------------------------- answers kept between maps

# Zones whose answers change slowly and come slowly: Team Cymru's IP to network mapping, whose
# servers often take seconds over a first answer or give none.
STEADY_ZONES = ("asn.cymru.com",)
Memory = dict[tuple[str, str], tuple[float, Answer]]
_MEMORY: Memory = {}


class Remembering:
    """A resolver in front of another that keeps the records of the steady zones for a day, so
    a process that makes many maps (the website, the MCP server, an audit) asks who announces
    an address once. Only an answer with records is kept: a failure or an empty answer is asked
    again. Every instance shares one memory unless given its own."""

    def __init__(
        self,
        resolver: Resolver,
        *,
        memory: Memory | None = None,
        ttl: float = 86400.0,
        size: int = 8192,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._resolver = resolver
        self.name = resolver.name
        self._memory = _MEMORY if memory is None else memory
        self._ttl, self._size, self._clock = ttl, size, clock

    async def query(self, name: str, rtype: str) -> Answer:
        key = (norm(name), rtype.upper())
        if not key[0].endswith(STEADY_ZONES):
            return await self._resolver.query(name, rtype)
        kept = self._memory.get(key)
        if kept is not None and self._clock() - kept[0] < self._ttl:
            return kept[1]
        answer = await self._resolver.query(name, rtype)
        if answer.ok:
            self._memory.pop(key, None)  # so the newest answer is the last to be dropped
            self._memory[key] = (self._clock(), answer)
            while len(self._memory) > self._size:
                del self._memory[next(iter(self._memory))]
        return answer


# ---------------------------------------------------------------- the cache in front


class Lookups:
    """Answers each (name, type) once, however many sources ask, and counts the queries.

    Concurrent askers share one in-flight query. A semaphore keeps the burst polite.
    """

    def __init__(self, resolver: Resolver, concurrency: int = 32) -> None:
        self._resolver = resolver
        self.name = resolver.name
        self._limit = asyncio.Semaphore(concurrency)
        self._pending: dict[tuple[str, str], asyncio.Task[Answer]] = {}
        self.count = 0

    async def query(self, name: str, rtype: str) -> Answer:
        key = (norm(name), rtype.upper())
        if key not in self._pending:
            self._pending[key] = asyncio.ensure_future(self._ask(*key))
        return await self._pending[key]

    async def _ask(self, name: str, rtype: str) -> Answer:
        async with self._limit:
            self.count += 1
            return await self._resolver.query(name, rtype)

    async def txt(self, name: str) -> Answer:
        return await self.query(name, "TXT")

    async def again(self, name: str, rtype: str) -> Answer:
        """The answer to a question, asked once more when the answer kept for it is a failure.
        For a zone whose servers are slow: the resolver often holds the answer a moment after
        the first question gave up."""
        key = (norm(name), rtype.upper())
        kept = self._pending.get(key)
        if kept is not None and kept.done() and not kept.result().answered:
            del self._pending[key]
        return await self.query(name, rtype)
