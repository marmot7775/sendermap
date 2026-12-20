"""What changed since an earlier map, in words: the lines the text and Markdown views show under
the map when it was compared with one (--since). Each line is a sentence; the views lay them
out."""

from __future__ import annotations

from ..compare import Changes, FindingChange, NameChange, ServiceChange, TierChange
from .view import STATUS

NAME = "Since the earlier map"
_THIS_RUN = "This run did not check"
_EARLIER_RUN = "The earlier run did not check"


def intro(changes: Changes) -> str:
    """The line under the heading: which map this one was compared with."""
    return f"Compared with the map made {_when(changes.since)}."


def lines(changes: Changes) -> list[str]:
    """One sentence per change, services first, then risks and warnings; the things this run
    did not check last. When nothing changed, one line says so."""
    s, f = changes.services, changes.findings
    said = [f"Added: {_service(c)}." for c in s.added]
    said += [f"New to the map: {_service(c)}. {_because(_EARLIER_RUN, c)}" for c in s.new_to_map]
    said += [f"Gone: {_service(c, was=True)}." for c in s.gone]
    said += [_tier(c) for c in s.tier_changed]
    said += [_name(c) for c in s.names if c.change != "not checked"]
    said += [f"New {c.severity}: {c.title}." for c in f.new]
    said += [
        f"New to the map: {c.title} ({c.severity}). {_because(_EARLIER_RUN, c)}"
        for c in f.new_to_map
    ]
    said += [f"Cleared {c.severity}: {c.title}." for c in f.cleared]
    unchecked = [
        f"Not checked this time: {_service(c, was=True)}. {_because(_THIS_RUN, c)}"
        for c in s.not_checked
    ]
    unchecked += [_name(c) for c in s.names if c.change == "not checked"]
    unchecked += [
        f"Not checked this time: {c.title} ({c.severity}). {_because(_THIS_RUN, c)}"
        for c in f.not_checked
    ]
    if not said:
        what = " in what both runs checked" if unchecked else ""
        said = [f"Nothing changed{what} since the map made {_when(changes.since)}."]
    return said + unchecked


def _when(since: str | None) -> str:
    """The earlier map's time as a date and minute in UTC, or "earlier" when unknown."""
    if not since:
        return "earlier"
    day, _, rest = since.partition("T")
    return f"{day} {rest[:5]} UTC" if rest else day


def _status(tier: str | None) -> str:
    return STATUS.get(tier, tier) if tier else "receives reports only"


def _service(change: ServiceChange, *, was: bool = False) -> str:
    status = _status(change.tier)
    at = f", at {', '.join(change.where)}" if change.where else ""
    return f"{change.service}, {'was ' if was else ''}{status.lower()}{at}"


def _because(who: str, change: ServiceChange | TierChange | NameChange | FindingChange) -> str:
    return f"{who} {_listed(change.not_checked)}."


def _listed(items: tuple[str, ...]) -> str:
    if len(items) < 3:
        return " or ".join(items)
    return f"{', '.join(items[:-1])} or {items[-1]}"


def _tier(change: TierChange) -> str:
    line = f"Status changed: {change.service}, {_status(change.old).lower()} to "
    line += f"{_status(change.new).lower()}."
    if not change.not_checked:
        return line
    weaker = _rank(change.new) > _rank(change.old)
    return f"{line} {_because(_THIS_RUN if weaker else _EARLIER_RUN, change)}"


def _rank(tier: str | None) -> int:
    order = list(STATUS)
    return order.index(tier) if tier in order else len(order)


def _name(change: NameChange) -> str:
    at = f"{change.service} at {change.where}"
    if change.change == "added":
        return f"Now also found: {at}."
    if change.change == "gone":
        return f"No longer found: {at}."
    if change.change == "new to the map":
        return f"New to the map: {at}. {_because(_EARLIER_RUN, change)}"
    return f"Not checked this time: {at}. {_because(_THIS_RUN, change)}"
