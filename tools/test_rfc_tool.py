#!/usr/bin/env python3
"""Tests for rfc_tool.py's `toc` command.

The table of contents of a plaintext RFC comes in three layouts: dot
leaders with a page number (RFC 7675, 7983, 8445), the dots run together
against the page number (RFC 8489), and bare entries (RFC 8656; RFC 8838
too, with one title wrapped over two lines). The command used to recognize
only the first, and printed nothing for the other two. Each layout is a
short fixture here, written as the RFC renders it, with the page header and
footer that fall inside a table that runs over a page. The last test reads
every RFC in the local cache -- skipped where there is none, as in CI -- and
requires each printed entry to be a heading of the body, and each heading of
the body to be an entry. That check reads the table with entries_of(), which
has a test of its own: a mismatch can be blamed on `toc` only if the reading
is right first.

Run: python3 tools/test_rfc_tool.py [-v]
"""
import contextlib
import io
import os
import pathlib
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rfc_tool  # noqa: E402

NUMBER = 4242
FOOTER = "Doe, et al.              Standards Track                    [Page 2]"
HEADER = "RFC 4242                           Example                        July 2018"
OVER_THE_PAGE = "\n\n\n" + FOOTER + "\n\x0c" + HEADER + "\n\n\n"

SPACED = """\
Abstract

   Example.

Table of Contents

   1.  Introduction  . . . . . . . . . . . . . . . . . . . . . . . .   3
   2.  Overview  . . . . . . . . . . . . . . . . . . . . . . . . . .   4
   Acknowledgements  . . . . . . . . . . . . . . . . . . . . . . . .  10
   Authors' Addresses  . . . . . . . . . . . . . . . . . . . . . . .  10
""" + OVER_THE_PAGE + """\
1.  Introduction

   Body text.
"""

# A title too long for one line: only its second line carries the leaders.
WRAPPED = """\
Table of Contents

   1.  Introduction  . . . . . . . . . . . . . . . . . . . . . . . .   3
      2.1.  A Long Title That Is Too Long For One Line and Wraps
           Onto a Second One  . . . . . . . . . . . . . . . . . . . .   5
   Appendix B.  Test Vectors  . . . . . . . . . . . . . . . . . . . .  64
      B.1.  A Sample Request with Long-Term Authentication and
            MESSAGE-INTEGRITY-SHA256  . . . . . . . . . . . . . . . .  65
""" + OVER_THE_PAGE + """\
1.  Introduction

   Body text.
"""

# A long title leaves room for a single dot before the page number, or none.
SQUEEZED = """\
Table of Contents

   4.  Multiplexing of ZRTP  . . . . . . . . . . . . . . . . . . . . .   5
   5.  Implicit Allocation of New Codepoints for TLS ContentTypes  .   5
      9.3.  Traversal Using Relays around NAT (TURN) Channel Numbers   11
   10. References  . . . . . . . . . . . . . . . . . . . . . . . . .  11

1.  Introduction

   Body text.
"""

GLUED = """\
Table of Contents

   1. Introduction ....................................................4
   2. Overview of Operation ...........................................5
      6.1. Forming a Request or an Indication ........................11
      B.1.  Sample Request with Long-Term Authentication with
            MESSAGE-INTEGRITY-SHA256 and USERHASH .....................65
   Acknowledgements ..................................................66
""" + OVER_THE_PAGE + """\
1.  Introduction

   Body text.
"""

BARE = """\
Table of Contents

   1.  Introduction
     3.1.  Transports
    18.10. RESERVATION-TOKEN
   Acknowledgements
   Authors' Addresses

1.  Introduction

   Body text.
"""

# RFC 8838 prints bare entries too, and one of its titles is too long for a
# line: the rest of the title follows on the next line, indented further.
BARE_WRAPPED_TOC = [
    "   1.  Introduction",
    "   5.  Handling the Initial ICE Description and Generating the Initial",
    "           ICE Response",
    "   6.  Handling the Initial ICE Response",
    "      6.1.  Some Subsection",
    "   Acknowledgements",
    "   Authors' Addresses",
]

BARE_WRAPPED = ("Table of Contents\n\n" + "\n".join(BARE_WRAPPED_TOC) +
                "\n\n1.  Introduction\n\n   Body text.\n")

NO_TABLE = """\
Example

   An RFC too short for a table of contents.

1.  Introduction

   Body text.
"""

# The phrase in the abstract, indented as text, is not the heading.
PHRASE_ONLY = """\
Abstract

   This RFC has no table of contents, although the words
   Table of Contents
   appear in its abstract.

1.  Introduction

   Body text.
"""

EMPTY_TABLE = """\
Table of Contents

1.  Introduction

   Body text.
"""

# What an entry or a heading opens with: "7.2.4.", "Appendix A.",
# "Appendix A.1." or "B.7.".
_TOKEN = r"(?:\d+(?:\.\d+)*|Appendix [A-Z](?:\.\d+)*|[A-Z]\.\d+(?:\.\d+)*)\."
_ENTRY = re.compile(r"^(" + _TOKEN + r")\s+(\S.*)$")
_PAGE_NUMBER = re.compile(r"[\s.]*\d+\s*$")
# A page number written after a dot: ".....11", ". . . . 40", ".   5".
_LEADER = re.compile(r"\.[\s.]*\d+\s*$")


def exit_status(code):
    """(status, message) of a SystemExit: sys.exit("text") carries the text,
    and the interpreter turns it into status 1 with the text on stderr."""
    return (1, code + "\n") if isinstance(code, str) else (code or 0, "")


def run_toc(number):
    """(exit code, stdout, stderr message) of `toc <number>` in this process."""
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rfc_tool.main(["toc", str(number)])
        except SystemExit as e:
            # sys.exit(<message>) carries the message here; run as a script
            # it goes to stderr and the status is 1.
            code, message = exit_status(e.code)
            err.write(message)
    return code, out.getvalue(), err.getvalue()


def normalize(text, paginated):
    """A title with its page number removed (when the layout has them) and
    its whitespace collapsed."""
    if paginated:
        text = _PAGE_NUMBER.sub("", text)
    return " ".join(text.split()).rstrip(".").rstrip()


def join(left, right):
    """Two lines of one title as one: a word broken after its hyphen at the
    end of a line (MESSAGE- / INTEGRITY-SHA256) comes back together."""
    return left + right if left.endswith("-") else left + " " + right


def entries_of(toc):
    """[(token or None, title)] for the lines `toc` prints. In a layout with
    page numbers, a title too long for one line has them only on its second
    line, so a line that ends without one is followed by the rest of that
    entry; a line with no section number and no entry waiting above it is an
    unnumbered entry. Without page numbers, a line that opens no entry and is
    indented further than the line above it is the rest of that entry's title
    (RFC 8838's section 5)."""
    paginated = any(_LEADER.search(line) for line in toc)
    entries, waiting = [], False
    previous_indent = None
    for line in toc:
        text = line.strip()
        indent = len(line) - len(line.lstrip())
        if waiting:
            entries[-1] = join(entries[-1], text)
            waiting = False
        elif (not paginated and not _ENTRY.match(text) and previous_indent is not None
              and indent > previous_indent):
            entries[-1] = join(entries[-1], text)
        else:
            entries.append(text)
            previous_indent = indent
            waiting = paginated and not re.search(r"\d+\s*$", line)
    out = []
    for text in entries:
        m = _ENTRY.match(text)
        out.append((m.group(1), normalize(m.group(2), paginated)) if m
                   else (None, normalize(text, paginated)))
    return out


def headings_of(lines):
    """({token: title}, [unnumbered column-0 lines]) of the body that follows
    the table of contents. A heading too long for one line continues on the
    next, indented."""
    start = next(i for i, line in enumerate(lines) if line.rstrip() == "Table of Contents")
    first = next(i for i in range(start + 1, len(lines)) if rfc_tool._HEADING_RE.match(lines[i]))
    paginated = any(_LEADER.search(line) for line in lines[start:first])
    tokens, bare, i = {}, [], first
    while i < len(lines):
        line = lines[i]
        if line and not line.startswith((" ", "\x0c")) and not rfc_tool.is_boilerplate(line):
            text = line.strip()
            while i + 1 < len(lines) and lines[i + 1].startswith(" "):
                i += 1
                text = join(text, lines[i].strip())
            m = _ENTRY.match(text)
            if m:
                tokens[m.group(1)] = normalize(m.group(2), False)
            else:
                bare.append(normalize(text, False))
        i += 1
    return tokens, bare


class Toc(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cache = pathlib.Path(tmp.name) / "cache"
        cache.mkdir()
        real_cache = rfc_tool.CACHE_DIR
        rfc_tool.CACHE_DIR = cache
        self.addCleanup(setattr, rfc_tool, "CACHE_DIR", real_cache)

    def toc(self, text):
        """(exit code, stdout, stderr) of `toc` on a cache holding `text`."""
        (rfc_tool.CACHE_DIR / f"rfc{NUMBER}.txt").write_text(text, encoding="utf-8")
        return run_toc(NUMBER)

    def test_dot_leaders_with_page_numbers(self):
        code, out, _ = self.toc(SPACED)
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [
            "   1.  Introduction  . . . . . . . . . . . . . . . . . . . . . . . .   3",
            "   2.  Overview  . . . . . . . . . . . . . . . . . . . . . . . . . .   4",
            "   Acknowledgements  . . . . . . . . . . . . . . . . . . . . . . . .  10",
            "   Authors' Addresses  . . . . . . . . . . . . . . . . . . . . . . .  10",
        ])

    def test_page_header_and_footer_inside_are_dropped(self):
        _, out, _ = self.toc(SPACED)
        for line in (FOOTER, HEADER, "\x0c"):
            self.assertNotIn(line, out.splitlines())

    def test_wrapped_entry_keeps_its_first_line(self):
        _, out, _ = self.toc(WRAPPED)
        self.assertEqual(out.splitlines()[:5], [
            "   1.  Introduction  . . . . . . . . . . . . . . . . . . . . . . . .   3",
            "      2.1.  A Long Title That Is Too Long For One Line and Wraps",
            "           Onto a Second One  . . . . . . . . . . . . . . . . . . . .   5",
            "   Appendix B.  Test Vectors  . . . . . . . . . . . . . . . . . . . .  64",
            "      B.1.  A Sample Request with Long-Term Authentication and",
        ])
        self.assertEqual(len(out.splitlines()), 6)

    def test_a_squeezed_leader_is_still_an_entry(self):
        _, out, _ = self.toc(SQUEEZED)
        self.assertEqual(len(out.splitlines()), 4)
        self.assertIn("      9.3.  Traversal Using Relays around NAT (TURN) Channel Numbers   11",
                      out.splitlines())
        self.assertIn("   5.  Implicit Allocation of New Codepoints for TLS ContentTypes  .   5",
                      out.splitlines())

    def test_dots_run_together_against_the_page_number(self):
        code, out, _ = self.toc(GLUED)
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[:2], [
            "   1. Introduction ....................................................4",
            "   2. Overview of Operation ...........................................5",
        ])
        self.assertEqual(len(out.splitlines()), 6)

    def test_bare_entries(self):
        code, out, _ = self.toc(BARE)
        self.assertEqual((code, out.splitlines()), (0, [
            "   1.  Introduction",
            "     3.1.  Transports",
            "    18.10. RESERVATION-TOKEN",
            "   Acknowledgements",
            "   Authors' Addresses",
        ]))

    def test_a_title_wrapped_in_a_bare_table_keeps_both_lines(self):
        code, out, _ = self.toc(BARE_WRAPPED)
        self.assertEqual((code, out.splitlines()), (0, BARE_WRAPPED_TOC))

    def test_body_text_is_not_read_as_entries(self):
        body_line = "   Body text, with dots that look like leaders . . . . . . . . . . . .  7"
        _, out, _ = self.toc(SPACED.replace("   Body text.\n", body_line + "\n"))
        self.assertEqual(len(out.splitlines()), 4)

    def test_no_table_of_contents_is_reported(self):
        code, out, err = self.toc(NO_TABLE)
        self.assertEqual((code, out), (1, ""))
        self.assertIn('no "Table of Contents" heading', err)

    def test_an_empty_table_is_reported(self):
        code, out, err = self.toc(EMPTY_TABLE)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("followed by no entries", err)

    def test_the_phrase_in_running_text_is_not_the_heading(self):
        code, _, err = self.toc(PHRASE_ONLY)
        self.assertEqual(code, 1)
        self.assertIn('no "Table of Contents" heading', err)

    def test_an_uncached_rfc_is_reported(self):
        code, out, err = run_toc(NUMBER + 1)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("is not cached", err)

    def test_the_table_ends_at_the_first_heading_of_the_body(self):
        # Numbered lines after the body's first heading are text, not entries.
        text = ("Table of Contents\n\n   1.  Introduction\n\n1.  Introduction\n\n"
                "   Text with a numbered line inside it:\n   2.  not an entry\n")
        self.assertEqual(self.toc(text)[1].splitlines(), ["   1.  Introduction"])

    def test_any_indentation_makes_a_numbered_line_an_entry(self):
        text = BARE.replace("     3.1.  Transports\n", "  3.1.  Transports\n")
        self.assertIn("  3.1.  Transports", self.toc(text)[1].splitlines())


class EntriesOf(unittest.TestCase):
    """entries_of() is how the cached-RFC check reads what `toc` prints. A
    mismatch with an RFC's body can be blamed on `toc` only if this reading
    is right first: on RFC 8838 it read the second line of a wrapped title as
    an entry of its own and reported the tool wrong."""

    def test_a_wrapped_title_in_a_bare_table_is_one_entry(self):
        self.assertEqual(entries_of(BARE_WRAPPED_TOC), [
            ("1.", "Introduction"),
            ("5.", "Handling the Initial ICE Description and Generating the Initial ICE Response"),
            ("6.", "Handling the Initial ICE Response"),
            ("6.1.", "Some Subsection"),
            (None, "Acknowledgements"),
            (None, "Authors' Addresses"),
        ])


@unittest.skipUnless(any(pathlib.Path(rfc_tool.CACHE_DIR).glob("rfc*.txt")),
                     "no RFC cache (tools/rfcs/cache/ is gitignored)")
class CachedRfcs(unittest.TestCase):
    """Every RFC in the local cache: what `toc` prints is the body's list of
    headings, in both directions."""

    def test_every_entry_is_a_heading_and_every_heading_an_entry(self):
        for path in sorted(rfc_tool.CACHE_DIR.glob("rfc*.txt")):
            with self.subTest(rfc=path.name):
                lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                number = int(re.match(r"rfc(\d+)\.txt", path.name).group(1))
                code, out, message = run_toc(number)
                self.assertEqual(code, 0, message)
                toc = out.splitlines()
                self.assertTrue(toc, "toc prints nothing")
                tokens, bare = headings_of(lines)
                toc_tokens = {token: title for token, title in entries_of(toc) if token}
                self.assertEqual(toc_tokens, tokens)
                for token, title in entries_of(toc):
                    if token is None:
                        self.assertIn(title, bare)


if __name__ == "__main__":
    unittest.main()
