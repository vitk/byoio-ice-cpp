#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""rfc_tool.py — fetch, cache, and search RFC plaintext locally.

Motivation: fetching RFC text through a rendering/pagination pipeline (e.g. a
generic "fetch this URL" tool) tends to keep returning the same front matter
(title page + table of contents) for long documents instead of the section
you actually need, and provides no way to grep across everything you've
already looked up. This tool downloads the IETF's own plaintext RFCs
directly (https://www.rfc-editor.org/rfc/rfcNNNN.txt) with a plain HTTP GET,
caches them under tools/rfcs/cache/ (gitignored), and provides small,
line-accurate commands for finding exactly the text you need.

Usage (run with `uv run tools/rfc_tool.py ...` or plain `python3`):
    rfc_tool.py fetch 8445 8489 [--force]
    rfc_tool.py fetch --all                 # everything in rfcs/manifest.json
    rfc_tool.py list                        # what's cached locally
    rfc_tool.py toc 8445                    # table of contents
    rfc_tool.py section 8445 7.2.4          # print one numbered section
    rfc_tool.py grep 8445 FINGERPRINT -C 2  # grep with context, boilerplate stripped
    rfc_tool.py search "FINGERPRINT mechanism MUST"   # across all cached RFCs

No third-party dependencies (stdlib only), so this also runs as plain
`python3 tools/rfc_tool.py ...` without uv or a venv.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
RFCS_DIR = SCRIPT_DIR / "rfcs"
CACHE_DIR = RFCS_DIR / "cache"
MANIFEST_PATH = RFCS_DIR / "manifest.json"
INDEX_PATH = CACHE_DIR / "index.json"

RFC_URL_TEMPLATE = "https://www.rfc-editor.org/rfc/rfc{number}.txt"
USER_AGENT = "byoio-ice-cpp-rfc-tool/1 (local dev cache; see tools/rfc_tool.py)"
FETCH_TIMEOUT_SECONDS = 20

# Running headers/footers and form-feed page breaks that IETF plaintext RFCs
# repeat on every page, e.g.:
#   "RFC 8445                           ICE                         July 2018"
#   "Keranen, et al.              Standards Track                   [Page 46]"
# These add noise to grep/section output without adding information, so
# grep/section/toc output filters them out by default.
_BOILERPLATE_RES = (
    re.compile(r"^RFC\s+\d+\s+\S.*\d{4}\s*$"),
    re.compile(r"^\S.*\[Page\s+\d+\]\s*$"),
    re.compile(r"^\x0c$"),
)

# The table of contents of an IETF plaintext RFC is the block that follows
# its "Table of Contents" heading and ends where the body begins. The
# entries come in four layouts, and only the first can be told from body
# text one line at a time:
#   "   7.2.4.  Sending the Request . . . . . . . . . . . . . . . . .  40"
#   "   6.1. Forming a Request or an Indication ........................11"
#   "     3.1.  Transports"
#   "1. Introduction ....................................................4"
# (RFC 7675, 7983 and 8445; RFC 8489; RFC 8656; RFC 5389). In the first
# three the entries are indented, so the table ends at the first heading in
# column 0. In the fourth they start in column 0 as well, and only the page
# number at the end of an entry tells it from a heading of the body. Matching
# leader dots line by line found nothing at all in the third, so the block is
# read as a whole, with the page headers and footers inside it dropped.
_TOC_TITLE = "Table of Contents"

# A page number after its dot leader at the end of a line: ". . . . . . 40",
# ".....11" or ".   5". An entry of a paginated table ends with one; a
# heading of the body never does. Two dots at least, or one after a space,
# so that a title ending in a version number is not read as a page.
_LEADER_RE = re.compile(r"(?:\.{2,}[\s.]*|\s\.[\s.]*)\d+\s*$")

# A numbered section heading, e.g. "7.2.4.  Sending the Request" or
# "7.  Performing Connectivity Checks". Captures the dotted section number.
_HEADING_RE = re.compile(r"^(\d+(?:\.\d+)*)\.\s+\S")


def is_boilerplate(line: str) -> bool:
    return any(pattern.match(line) for pattern in _BOILERPLATE_RES)


@dataclass
class ManifestEntry:
    number: int
    note: str = ""


@dataclass
class IndexEntry:
    number: int
    title: str
    bytes: int
    lines: int


def load_manifest() -> list[ManifestEntry]:
    if not MANIFEST_PATH.exists():
        return []
    data = json.loads(MANIFEST_PATH.read_text())
    return [ManifestEntry(number=e["number"], note=e.get("note", "")) for e in data]


def cache_path(number: int) -> Path:
    return CACHE_DIR / f"rfc{number}.txt"


# Left-anchored fields in an RFC's header block, across eras: modern RFCs
# have "ISSN:"; older ones stop at "Category:". Some header lines carry a
# trailing right-justified author/org name or date on the *same* line as one
# of these fields; others (older RFCs with 3+ authors) spill the remaining
# authors/orgs/date onto their own bare continuation lines with no field
# label at all, e.g.:
#   Category: Standards Track                                    dynamicsoft
#                                                                 C. Huitema
#                                                                  Microsoft
#                                                                    R. Mahy
#                                                                      Cisco
#                                                                 March 2003
_HEADER_FIELD_RE = re.compile(
    r"^(Internet Engineering Task Force|Network Working Group|"
    r"Request for Comments:|Obsoletes:|Updates:|Category:|ISSN:)"
)
# A bare "Month YYYY" line, e.g. "July 2018" or "March 2003" -- the date is
# often the last thing to land on its own continuation line.
_DATE_TAIL_RE = re.compile(r"^\s*[A-Za-z]+\s+\d{4}\s*$")


def parse_title(text: str) -> str:
    """Best-effort extraction of an RFC's title from its plaintext body.

    IETF plaintext RFCs put the title centered, after the header block
    (author/RFC-number/category/ISSN lines, possibly spilling onto several
    unlabeled continuation lines for additional authors) and a blank line,
    and before "Abstract". This walks past the header block itself --
    tracking whether a labeled header field has been seen and whether a
    blank line has followed it -- rather than assuming a fixed line offset,
    since the header's line count varies with the RFC's author count and era.
    """
    lines = text.splitlines()
    limit = min(len(lines), 40)
    i = 0
    seen_header_field = False
    seen_post_header_blank = False
    while i < limit:
        line = lines[i]
        if not line.strip():
            if seen_header_field:
                seen_post_header_blank = True
            i += 1
            continue
        if _HEADER_FIELD_RE.match(line):
            seen_header_field = True
            i += 1
            continue
        if _DATE_TAIL_RE.match(line):
            i += 1
            continue
        if seen_header_field and not seen_post_header_blank:
            # Still inside the ragged continuation-author block.
            i += 1
            continue
        break
    title_lines: list[str] = []
    while i < len(lines) and lines[i].strip():
        title_lines.append(lines[i].strip())
        i += 1
    return " ".join(title_lines) if title_lines else "(title not found)"


def fetch_one(number: int, force: bool) -> tuple[int, str]:
    """Downloads one RFC. Returns (number, status) where status is one of
    'cached' (already present, not re-fetched), 'fetched', or an error string.
    """
    path = cache_path(number)
    if path.exists() and not force:
        return number, "cached"
    url = RFC_URL_TEMPLATE.format(number=number)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_SECONDS) as resp:
            data = resp.read()
    except urllib.error.HTTPError as e:
        return number, f"error: HTTP {e.code}"
    except urllib.error.URLError as e:
        return number, f"error: {e.reason}"
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return number, "fetched"


def rebuild_index() -> list[IndexEntry]:
    entries: list[IndexEntry] = []
    if not CACHE_DIR.exists():
        return entries
    for path in sorted(CACHE_DIR.glob("rfc*.txt")):
        m = re.match(r"rfc(\d+)\.txt$", path.name)
        if not m:
            continue
        number = int(m.group(1))
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        entries.append(
            IndexEntry(
                number=number,
                title=parse_title(text),
                bytes=len(text.encode("utf-8")),
                lines=text.count("\n") + 1,
            )
        )
    INDEX_PATH.write_text(
        json.dumps([e.__dict__ for e in entries], indent=2) + "\n"
    )
    return entries


def load_or_build_index() -> list[IndexEntry]:
    if INDEX_PATH.exists():
        try:
            data = json.loads(INDEX_PATH.read_text())
            return [IndexEntry(**e) for e in data]
        except (json.JSONDecodeError, TypeError):
            pass
    return rebuild_index()


def cached_numbers() -> list[int]:
    return sorted(
        int(m.group(1))
        for p in CACHE_DIR.glob("rfc*.txt")
        if (m := re.match(r"rfc(\d+)\.txt$", p.name))
    )


def require_cached(number: int) -> Path:
    path = cache_path(number)
    if not path.exists():
        sys.exit(
            f"RFC {number} is not cached. Run: rfc_tool.py fetch {number}"
        )
    return path


# ---- subcommands ----


def cmd_fetch(args: argparse.Namespace) -> None:
    numbers: list[int]
    if args.all:
        manifest = load_manifest()
        if not manifest:
            sys.exit(f"--all requested but {MANIFEST_PATH} is empty or missing.")
        numbers = [e.number for e in manifest]
    else:
        if not args.numbers:
            sys.exit("Provide one or more RFC numbers, or use --all.")
        numbers = [int(n) for n in args.numbers]

    any_fetched = False
    errors = 0
    for number in numbers:
        number, status = fetch_one(number, force=args.force)
        print(f"RFC {number}: {status}")
        if status == "fetched":
            any_fetched = True
        elif status.startswith("error"):
            errors += 1
    if any_fetched or args.force:
        rebuild_index()
    if errors:
        # A run that only printed its errors left the next command to work
        # with whatever arrived.
        sys.exit(f"{errors} of {len(numbers)} RFC(s) could not be fetched (see above).")


def cmd_list(args: argparse.Namespace) -> None:
    entries = load_or_build_index()
    if not entries:
        print("No RFCs cached yet. Try: rfc_tool.py fetch --all")
        return
    manifest_notes = {e.number: e.note for e in load_manifest()}
    for e in sorted(entries, key=lambda e: e.number):
        note = manifest_notes.get(e.number, "")
        note_suffix = f"  -- {note}" if note else ""
        print(f"RFC {e.number:<6} {e.lines:>5} lines  {e.title}{note_suffix}")


def _first_line_of_a_wrapped_entry(lines: list[str], i: int) -> bool:
    """Whether line `i` opens an entry too long for one line: RFC 5389
    prints such a title in column 0 without its page number, which follows
    on the next line, indented."""
    for follow in lines[i + 1 :]:
        if not follow.strip() or is_boilerplate(follow):
            continue
        return follow.startswith(" ") and _LEADER_RE.search(follow) is not None
    return False


def toc_lines(lines: list[str]) -> list[str] | None:
    """The table of contents: every line between its heading and the first
    heading of the body, blank lines and page headers and footers dropped.
    None when the RFC has no "Table of Contents" heading.

    A numbered line in column 0 ends the table unless it is an entry. It is
    one when it ends with its page number (RFC 5389's entries are flush
    left), or, once such an entry has been seen, when it opens a wrapped
    one."""
    start = next((i for i, line in enumerate(lines) if line.rstrip() == _TOC_TITLE), None)
    if start is None:
        return None
    flush_left = False
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if not _HEADING_RE.match(lines[i]):
            continue
        if _LEADER_RE.search(lines[i]):
            flush_left = True
        elif not (flush_left and _first_line_of_a_wrapped_entry(lines, i)):
            end = i
            break
    return [
        line.rstrip()
        for line in lines[start + 1 : end]
        if line.strip() and not is_boilerplate(line)
    ]


def cmd_toc(args: argparse.Namespace) -> None:
    path = require_cached(args.number)
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    entries = toc_lines(lines)
    if entries is None:
        sys.exit(f'RFC {args.number}: no "{_TOC_TITLE}" heading in the cached text.')
    for line in entries:
        print(line)
    if not entries:
        sys.exit(f'RFC {args.number}: "{_TOC_TITLE}" is followed by no entries.')


def cmd_grep(args: argparse.Namespace) -> None:
    path = require_cached(args.number)
    flags = 0 if args.case_sensitive else re.IGNORECASE
    pattern = re.compile(args.pattern, flags)
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()

    matched_indices = [i for i, line in enumerate(lines) if pattern.search(line)]
    if not matched_indices:
        print(f"No matches for {args.pattern!r} in RFC {args.number}.")
        return

    printed_ranges: list[tuple[int, int]] = []
    for i in matched_indices:
        lo = max(0, i - args.context)
        hi = min(len(lines), i + args.context + 1)
        if printed_ranges and lo <= printed_ranges[-1][1]:
            printed_ranges[-1] = (printed_ranges[-1][0], hi)
        else:
            printed_ranges.append((lo, hi))

    for range_idx, (lo, hi) in enumerate(printed_ranges):
        if range_idx > 0:
            print("--")
        for i in range(lo, hi):
            line = lines[i]
            if is_boilerplate(line):
                continue
            marker = ">" if pattern.search(line) else " "
            print(f"{i + 1:>6}{marker} {line}")


def cmd_search(args: argparse.Namespace) -> None:
    flags = 0 if args.case_sensitive else re.IGNORECASE
    pattern = re.compile(args.pattern, flags)
    numbers = [int(n) for n in args.numbers] if args.numbers else cached_numbers()
    if not numbers:
        sys.exit("No RFCs cached yet. Try: rfc_tool.py fetch --all")

    total_matches = 0
    for number in numbers:
        path = cache_path(number)
        if not path.exists():
            continue
        for i, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines()):
            if is_boilerplate(line):
                continue
            if pattern.search(line):
                print(f"RFC {number}:{i + 1}: {line.strip()}")
                total_matches += 1
    if total_matches == 0:
        print(f"No matches for {args.pattern!r} in {len(numbers)} cached RFC(s).")


def cmd_section(args: argparse.Namespace) -> None:
    path = require_cached(args.number)
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    section_id = args.section.rstrip(".")
    start_re = re.compile(rf"^{re.escape(section_id)}\.\s+\S")

    start = next((i for i, line in enumerate(lines) if start_re.match(line)), None)
    if start is None:
        sys.exit(f"Section {section_id} not found in RFC {args.number}.")

    # The sub-sections of this one, "7.2.4.1." of "7.2.4", do not end it.
    own_prefix = section_id + "."
    end = len(lines)
    for i in range(start + 1, len(lines)):
        m = _HEADING_RE.match(lines[i])
        if m:
            other = m.group(1)
            if other == section_id or other.startswith(own_prefix):
                continue  # a sub-section of the one we're printing
            end = i
            break

    for i in range(start, end):
        if not is_boilerplate(lines[i]):
            print(lines[i])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch, cache, and search RFC plaintext locally for byoio-ice-cpp development."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="Download RFC(s) into the local cache.")
    p_fetch.add_argument("numbers", nargs="*", help="RFC numbers to fetch, e.g. 8445 8489")
    p_fetch.add_argument(
        "--all", action="store_true", help=f"Fetch every RFC listed in {MANIFEST_PATH.relative_to(SCRIPT_DIR.parent)}"
    )
    p_fetch.add_argument("--force", action="store_true", help="Re-download even if already cached.")
    p_fetch.set_defaults(func=cmd_fetch)

    p_list = sub.add_parser("list", help="List cached RFCs.")
    p_list.set_defaults(func=cmd_list)

    p_toc = sub.add_parser("toc", help="Print a cached RFC's table of contents.")
    p_toc.add_argument("number", type=int)
    p_toc.set_defaults(func=cmd_toc)

    p_section = sub.add_parser("section", help="Print one numbered section's full text, e.g. 7.2.4.")
    p_section.add_argument("number", type=int)
    p_section.add_argument("section", help='Dotted section number, e.g. "7.2.4"')
    p_section.set_defaults(func=cmd_section)

    p_grep = sub.add_parser("grep", help="Search within one cached RFC, with context.")
    p_grep.add_argument("number", type=int)
    p_grep.add_argument("pattern", help="Regex pattern (case-insensitive by default).")
    p_grep.add_argument("-C", "--context", type=int, default=2, help="Lines of context (default: 2).")
    p_grep.add_argument("--case-sensitive", action="store_true")
    p_grep.set_defaults(func=cmd_grep)

    p_search = sub.add_parser("search", help="Search across all (or selected) cached RFCs.")
    p_search.add_argument("pattern", help="Regex pattern (case-insensitive by default).")
    p_search.add_argument("numbers", nargs="*", help="Optional: restrict to these RFC numbers.")
    p_search.add_argument("--case-sensitive", action="store_true")
    p_search.set_defaults(func=cmd_search)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
