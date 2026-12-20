"""sendermap example.com

Exit codes, for scripts and agents: 0 the map was built, 2 bad input, 3 the domain's own records
could not be read, so there is no map to show.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

import httpx
from rich.console import Console

from . import __version__
from .compare import Changes, Map, NotAMapError, compare, earlier
from .dns import DohResolver, Resolver, SystemResolver, doh_client
from .engine import clean_domain, map_domain, unreadable
from .model import SenderMap
from .reconcile import names, split
from .render import markdown, text
from .sources.ct import default_cache

MAPPED = 0
BAD_INPUT = 2
UNREADABLE = 3


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # No domain is called mcp, since a domain has a dot.
    return _mcp(argv[1:]) if argv[:1] == ["mcp"] else _mapped(argv)


def _mapped(argv: list[str]) -> int:
    args = _parser().parse_args(argv)  # argparse exits with 2 on a bad flag
    if problem := _inputs(args):
        print(f"sendermap: {problem}", file=sys.stderr)
        return BAD_INPUT
    try:
        result = asyncio.run(_map(args))
    except ValueError as e:
        print(f"sendermap: {e}", file=sys.stderr)
        return BAD_INPUT
    except KeyboardInterrupt:
        return 130
    if unread := unreadable(result):
        print(
            f"sendermap: no map: {result.domain}'s own records could not be read ({unread})",
            file=sys.stderr,
        )
        return UNREADABLE
    try:
        with _destination(args.output) as out:
            _write(result, args, out)
    except OSError as e:
        print(f"sendermap: cannot write {args.output}: {e.strerror}", file=sys.stderr)
        return BAD_INPUT
    return MAPPED


def _mcp(argv: list[str]) -> int:
    """`sendermap mcp`: the MCP server over stdio, until the client closes it."""
    argparse.ArgumentParser(
        prog="sendermap mcp",
        description="Serve Sendermap's tools over MCP on stdio. Needs the mcp extra.",
    ).parse_args(argv)
    try:
        from .mcp_server import serve  # noqa: PLC0415 (only this command needs fastmcp)
    except ImportError:
        print(
            "sendermap: the mcp command needs the mcp extra: uvx --from 'sendermap[mcp]' "
            "sendermap mcp",
            file=sys.stderr,
        )
        return BAD_INPUT
    serve()
    return MAPPED


async def _map(args: argparse.Namespace) -> SenderMap:
    console = Console(stderr=True)
    async with httpx.AsyncClient() as http, doh_client() as dns_http:
        resolver: Resolver = DohResolver(dns_http) if args.doh else SystemResolver()
        # The spinner goes to stderr, and only to a terminal: a pipe or a log gets nothing.
        spinner = console.status(f"Mapping {args.domain}...", spinner="dots")
        with spinner if console.is_terminal else contextlib.nullcontext():

            async def progress(step: str) -> None:
                if console.is_terminal:
                    spinner.update(f"{args.domain}: {step}...")

            return await map_domain(
                args.domain,
                checked_at=datetime.now(UTC),
                resolver=resolver,
                http=http,
                use_web=not args.no_web,
                use_subdomains=not args.no_subdomains,
                use_ct=args.ct,
                ct_cache=default_cache(),
                progress=progress,
                claimed=args.claimed,
                stop_early=args.stop_early_dkim,
            )


@contextlib.contextmanager
def _destination(path: str | None) -> Iterator[TextIO]:
    if path is None:
        yield sys.stdout
        return
    with Path(path).open("w", encoding="utf-8") as file:
        yield file


def _write(result: SenderMap, args: argparse.Namespace, out: TextIO) -> None:
    found = _changes(result, args.since_map)
    if args.json:
        data = result.to_dict()
        if found is not None:
            data["changes"] = found.to_dict()
        out.write(json.dumps(data, indent=2, default=str) + "\n")
    elif args.markdown:
        out.write(markdown.render(result, evidence=args.evidence))
        if found is not None:
            out.write(markdown.changes(found))
    else:
        # a file gets the text view without colour or terminal codes
        console = (
            Console() if out is sys.stdout else Console(file=out, color_system=None, width=100)
        )
        text.render(result, console, evidence=args.evidence)
        if found is not None:
            text.show_changes(found, console)


def _inputs(args: argparse.Namespace) -> str | None:
    """Read the files the flags name into `args`, before any lookup; what is wrong, or None."""
    try:
        args.claimed = _claimed(args)
    except (OSError, UnicodeDecodeError) as e:
        why = e.strerror if isinstance(e, OSError) else "not UTF-8 text"
        return f"cannot read {args.claimed_file}: {why}"
    try:
        args.since_map = _since(args)
    except ValueError as e:  # a bad domain, or a --since file that is not its map
        return str(e)
    return None


def _since(args: argparse.Namespace) -> Map | None:
    """The earlier map named by --since, read and checked before any lookup is made; a
    ValueError in one clause when the domain or the file will not do."""
    if not args.since:
        return None
    domain = clean_domain(args.domain)
    path = args.since
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise ValueError(f"cannot read {path}: {e.strerror}") from e
    except UnicodeDecodeError as e:
        raise ValueError(f"{path} is not JSON") from e
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"{path} is not JSON") from e
    try:
        return earlier(data, domain)
    except NotAMapError as e:
        raise ValueError(f"{path} {e}") from e


def _changes(result: SenderMap, since: Map | None) -> Changes | None:
    """Today's map against the earlier one, both as plain JSON values; None without --since."""
    if since is None:
        return None
    return compare(since, json.loads(json.dumps(result.to_dict(), default=str)))


def _claimed(args: argparse.Namespace) -> list[str]:
    """The names given with --claimed and the lines of --claimed-file, in that order."""
    given = split(args.claimed or "")
    if args.claimed_file:
        given += Path(args.claimed_file).read_text(encoding="utf-8").splitlines()
    return names(given)


EPILOG = """\
commands:
  sendermap mcp  serve the map and vendor tools over MCP on stdio (needs the mcp extra).

exit codes:
  0  the map was built and written.
  2  bad input: a malformed domain, an unknown flag, a --claimed-file that cannot be read, a
     --since file that is missing, not JSON, not a sendermap/1 map or a map of another domain,
     or an --output that cannot be written. The message on stderr says which. A --since file is
     checked before any lookup is made.
  3  no map: both the TXT and the MX lookups at the domain itself failed, so the resolver, not
     the domain, decided the answer. Try again, or try --doh.

Progress shows on stderr while the map is built, and only when stderr is a terminal, so stdout
and --output hold the map alone. The JSON keeps the sendermap/1 contract (sendermap.schema()):
it grows by addition only, so ignore fields and values you do not know."""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sendermap",
        description=(
            "See every service that sends email as a domain, with the public record behind each "
            "one. Everything comes from public sources: DNS, certificate logs and the domain's "
            "own website."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "domain",
        help=(
            "The domain to map. A URL or an email address works too: the domain is taken from it."
        ),
    )
    out = p.add_mutually_exclusive_group()
    out.add_argument(
        "--json",
        action="store_true",
        help=(
            "Write the whole map as JSON, schema sendermap/1, for scripts and agents. Every claim, "
            "gap and setup item is in it, with its evidence."
        ),
    )
    out.add_argument(
        "--markdown",
        action="store_true",
        help="Write a Markdown summary, for pasting into a ticket or a report.",
    )
    p.add_argument(
        "--output",
        metavar="PATH",
        help=(
            "Write the map to PATH instead of stdout, in the format chosen (text without colour "
            "when neither --json nor --markdown is given). The file is replaced if it exists."
        ),
    )
    p.add_argument(
        "--evidence",
        action="store_true",
        help=(
            "Show every piece of evidence under each service, not just the one that decided its "
            "tier. Applies to the text and Markdown views; JSON always has all of it."
        ),
    )
    p.add_argument(
        "--no-web",
        action="store_true",
        help=(
            "Do not read the domain's homepage or subprocessor page. The map then says the "
            "website was not checked."
        ),
    )
    p.add_argument(
        "--no-subdomains",
        action="store_true",
        help=(
            "Map the domain itself only, without searching for sending subdomains such as email. "
            "or mg. The map says they were not searched."
        ),
    )
    p.add_argument(
        "--stop-early-dkim",
        action="store_true",
        help=(
            "Ask the DKIM selectors of services SPF, MX and CNAMEs name first, and stop once each "
            "has a key. Faster, but a key under another service's name can be missed; the map "
            "lists the names it left unasked as not checked. By default every selector is asked."
        ),
    )
    p.add_argument(
        "--ct",
        action="store_true",
        help=(
            "Also read crt.sh, which holds expired certificates too, and resolve every name the "
            "certificate logs hold now. Slow; each log is cached for a day."
        ),
    )
    p.add_argument(
        "--claimed",
        metavar="NAMES",
        help=(
            "The services the domain's owner says they use, comma separated. The map holds them "
            "against what it found: confirmed, unclaimed, unfound and unknown."
        ),
    )
    p.add_argument(
        "--claimed-file",
        metavar="FILE",
        help="The same as --claimed, one name per line, read from FILE.",
    )
    p.add_argument(
        "--since",
        metavar="FILE",
        help=(
            "Compare with an earlier map of the same domain saved with --json, and add what "
            "changed: services added, gone or with a new status, and risks and warnings new or "
            "cleared. Something the earlier map found through a source this run did not check is "
            "listed as not checked this time, not as gone. In --json it is the changes block."
        ),
    )
    p.add_argument(
        "--doh",
        action="store_true",
        help=(
            "Look up DNS over HTTPS through Cloudflare instead of this machine's resolver. Use it "
            "where the local resolver cannot be trusted."
        ),
    )
    p.add_argument("--version", action="version", version=f"sendermap {__version__}")
    return p


if __name__ == "__main__":
    raise SystemExit(main())
