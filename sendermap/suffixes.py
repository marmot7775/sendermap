"""The public suffix list: where one owner's names end and the registry's begin."""

from __future__ import annotations

import functools

from publicsuffixlist import PublicSuffixList


@functools.cache
def _suffixes() -> PublicSuffixList:
    """The registries' own suffixes (the list's ICANN part). A host's suffix such as github.io
    is one owner's domain to the DNS, so it is not counted."""
    return PublicSuffixList(only_icann=True)


def is_public(name: str) -> bool:
    """Whether `name` is a public suffix, such as com or co.uk, under which names belong to
    different owners."""
    return bool(_suffixes().is_public(name))


def registered(name: str) -> str | None:
    """The registered domain `name` sits in (example.co.uk for mail.example.co.uk), or None for
    a public suffix."""
    found = _suffixes().privatesuffix(name)
    return str(found) if found else None
