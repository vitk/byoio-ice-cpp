#!/usr/bin/env python3
"""Tests for rfc_tool.py's `toc` command.

The table of contents of a plaintext RFC comes in four layouts: dot
leaders with a page number (RFC 7675, 7983, 8445), the dots run together
against the page number (RFC 8489), bare entries (RFC 8656; RFC 8838 too,
with one title wrapped over two lines), and entries flush left with the dots
run together (RFC 5389). The command used to recognize only the first, and
printed nothing for the others. Each layout is a short fixture here, written
as the RFC renders it, with the page header and footer that fall inside a
table that runs over a page. The last test reads every RFC in the local
cache -- skipped where there is none -- and requires each printed entry to
be a heading of the body, and each heading of the body to be an entry,
except headings the RFC's own table is known to leave out (UNLISTED_HEADINGS
names them, for five RFCs). The headings are read without the tool: a line
in column 0 that ends with a page number is an entry of a table, and any
other is a heading. That check reads the table with entries_of(), which has
a test of its own: a mismatch can be blamed on `toc` only if the reading is
right first. What it compares is disagreements(), which is tested on a small
table, so that part is covered where there is no cache too.

Run: python3 tools/test_rfc_tool.py [-v]
"""
import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest
import urllib.error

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

# RFC 5389 prints its entries flush left, like the headings of the body, and
# runs the dots together against the page number. One entry too long for a
# line continues on the next, indented; its first line has no page number.
FLUSH_LEFT = """\
Table of Contents

1. Introduction ....................................................4
2. Evolution from RFC 3489 .........................................4
   7.1. Forming a Request or an Indication ........................12
        16.2.1. Attack I: Distributed DoS (DDoS) against a
               Target ............................................41
""" + OVER_THE_PAGE + """\
8. FINGERPRINT Mechanism ..........................................20

1.  Introduction

   Body text.
"""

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
# An appendix labelled by its letter alone. RFC 4122's table lists
# "A. Appendix A - Sample Implementation" and RFC 3986's
# "A.  Collected ABNF for URI"; the headings are "Appendix A.  ...". One
# space follows the letter, or two.
_LABEL = re.compile(r"^([A-Z])\.\s+(\S.*)$")
_PAGE_NUMBER = re.compile(r"[\s.]*\d+\s*$")
# A page number written after a dot leader: ".....11", ". . . . 40", ".   5".
# Two dots at least, or one after a space, as in the tool, so that a title
# ending in a version number is no page.
_LEADER = re.compile(r"(?:\.{2,}[\s.]*|\s\.[\s.]*)\d+\s*$")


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


def split_entry(text):
    """(token or None, title) of an entry or a heading, the title not yet
    normalized; the token is None when there is no section number. A lone
    appendix letter is read as the heading it names: "A." is "Appendix A."
    (RFC 4122 labels its appendices that way in the table)."""
    m = _ENTRY.match(text)
    if m:
        return m.group(1), m.group(2)
    m = _LABEL.match(text)
    return (f"Appendix {m.group(1)}.", m.group(2)) if m else (None, text)


def entries_of(toc):
    """[(token or None, title)] for the lines `toc` prints. In a layout with
    page numbers, a title too long for one line has them only on its second
    line, so a line that ends without one is followed by the rest of that
    entry; a line with no section number and no entry waiting above it is an
    unnumbered entry. Without page numbers, a line that opens no entry and is
    indented further than the line above it is the rest of that entry's title
    (RFC 8838's section 5). A lone appendix letter is that appendix
    (split_entry)."""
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
        token, title = split_entry(text)
        out.append((token, normalize(title, paginated)))
    return out


def headings_of(lines):
    """({token: title}, [unnumbered column-0 lines]) of a document's
    headings, read without the tool's help: a line in column 0 that ends
    with a page number is an entry of the table of contents, and any other
    is a heading. (A bare table indents its entries; a paginated one gives
    each its page.) A heading too long for one line continues on the next,
    indented, as does an entry. A lone appendix letter is that appendix
    (split_entry)."""
    title_line = next((i for i, line in enumerate(lines) if line.rstrip() == "Table of Contents"), 0)
    tokens, bare, i = {}, [], title_line
    while i < len(lines):
        line = lines[i]
        if line and not line.startswith((" ", "\x0c")) and not rfc_tool.is_boilerplate(line):
            text = line.strip()
            while i + 1 < len(lines) and lines[i + 1].startswith(" "):
                i += 1
                text = join(text, lines[i].strip())
            if not _LEADER.search(text):
                token, title = split_entry(text)
                if token:
                    tokens[token] = normalize(title, False)
                else:
                    bare.append(normalize(title, False))
        i += 1
    return tokens, bare


# Headings of the body that an RFC's own table of contents does not list.
# Each of these RFCs sets sub-subsections as headings, in column 0 like every
# other, and its table stops above them: RFC 4122 leaves out the four under
# 4.2.1, RFC 3986 the three under 6.2.2, RFC 4291 the two under 2.5.5, RFC
# 6335 those under 10.3 and 8.1, and RFC 8839 nineteen under 4.2.1, 4.4.1,
# 4.4.2 and 4.4.3. `toc` prints the table as the RFC lays it out, so these
# are missing there by the RFC's doing, not the tool's. The check below
# requires the set of unlisted headings to be exactly this: one more means the
# tool dropped an entry, and one listed here that the table does print means
# the exception is stale.
UNLISTED_HEADINGS = {
    "rfc4122.txt": {"4.2.1.1.", "4.2.1.2.", "4.2.1.3.", "4.2.1.4."},
    "rfc3986.txt": {"6.2.2.1.", "6.2.2.2.", "6.2.2.3."},
    "rfc4291.txt": {"2.5.5.1.", "2.5.5.2."},
    "rfc6335.txt": {"10.3.1.", "10.3.2.", "8.1.1.", "8.1.2."},
    "rfc8839.txt": {
        "4.2.1.1.", "4.2.1.2.", "4.2.1.3.", "4.2.1.4.", "4.2.1.5.", "4.2.1.6.",
        "4.4.1.1.", "4.4.1.1.1.", "4.4.1.1.2.", "4.4.1.1.3.", "4.4.1.2.",
        "4.4.1.2.1.", "4.4.1.2.2.", "4.4.1.3.", "4.4.2.1.", "4.4.2.2.",
        "4.4.3.1.", "4.4.3.1.1.", "4.4.3.2.",
    },
}

# Cached RFCs with no table of contents at all (RFC 2202 is test
# vectors). `toc` reports that instead of printing nothing.
RFCS_WITHOUT_A_TABLE = {"rfc2202.txt"}


def disagreements(entries, tokens, bare, unlisted=frozenset()):
    """What is wrong with a table of contents that prints `entries` (from
    entries_of) for a body whose headings are `tokens` and whose unnumbered
    headings are `bare` (from headings_of), given that the RFC is known not
    to list the tokens in `unlisted`. Empty when there is nothing."""
    printed = {token: title for token, title in entries if token}
    wrong = [f"{token} is printed, but is not a heading of the body"
             for token in printed if token not in tokens]
    wrong += [f"{token} is printed as {title!r}, the heading reads {tokens[token]!r}"
              for token, title in printed.items()
              if token in tokens and tokens[token] != title]
    wrong += [f"{title!r} is printed, but is not a heading of the body"
              for token, title in entries if token is None and title not in bare]
    wrong += [f"{token} is a heading of the body, but is not printed"
              for token in sorted(set(tokens) - set(printed) - set(unlisted))]
    wrong += [f"{token} is in the list of unlisted headings, but is printed"
              for token in sorted(set(unlisted) & set(printed))]
    return wrong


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

    def test_entries_flush_left(self):
        # RFC 5389: the entries start in column 0 like the headings of the
        # body, and only their page numbers tell them apart. Until the reader
        # knew that, it took the first entry for the body's first heading and
        # printed nothing. The entry wrapped over two lines has no page
        # number on its first, and is still printed in full.
        code, out, _ = self.toc(FLUSH_LEFT)
        self.assertEqual((code, out.splitlines()), (0, [
            "1. Introduction ....................................................4",
            "2. Evolution from RFC 3489 .........................................4",
            "   7.1. Forming a Request or an Indication ........................12",
            "        16.2.1. Attack I: Distributed DoS (DDoS) against a",
            "               Target ............................................41",
            "8. FINGERPRINT Mechanism ..........................................20",
        ]))

    def test_a_flush_left_table_still_ends_at_the_body(self):
        # The first heading of the body wraps, as RFC 8838's do. Unlike the
        # second line of a wrapped entry, its second line has no page number.
        text = FLUSH_LEFT.replace("\n1.  Introduction\n\n   Body text.\n",
                                  "\n1.  Introduction and\n    Overview of Operation\n\n   Body text.\n")
        self.assertEqual(self.toc(text)[1].splitlines()[-1],
                         "8. FINGERPRINT Mechanism ..........................................20")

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

    def test_an_appendix_labelled_by_its_letter_pairs_with_its_heading(self):
        # RFC 4122's table and its headings, in the RFC's own words. Until
        # the reader knew the letter label, the entry and the heading did not
        # pair, and the check of the cached RFCs reported both.
        rfc = ("Table of Contents\n\n"
               "   1.  Introduction  . . . . . . . . . . . . . . . . . . . . . . .   3\n"
               "   A. {title}  . . . . . . . . . . . . . . . . . . . . . . . .  18\n\n"
               "1.  Introduction\n\n   Body text.\n\n"
               "Appendix A.  {title}\n\n   Code.\n")

        def wrong(text):
            _, out, _ = self.toc(text)
            tokens, bare = headings_of(text.splitlines())
            return disagreements(entries_of(out.splitlines()), tokens, bare)

        self.assertEqual(wrong(rfc.format(title="Appendix A - Sample Implementation")), [])
        # The letter as the label of the heading too.
        self.assertEqual(wrong(rfc.format(title="Sample Implementation").replace(
            "Appendix A.  Sample Implementation", "A. Sample Implementation")), [])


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

    def test_a_lone_appendix_letter_names_that_appendix(self):
        # RFC 4122's table: "A. Appendix A - Sample Implementation". The
        # letter is the label; what follows is the title.
        self.assertEqual(entries_of(["   A. Appendix A - Sample Implementation  . . . . .  18",
                                     "   B. Appendix B - Sample Output of utest  . . . . . . . . .  29"]),
                         [("Appendix A.", "Appendix A - Sample Implementation"),
                          ("Appendix B.", "Appendix B - Sample Output of utest")])


class Disagreements(unittest.TestCase):
    """The comparison the cached-RFC check makes, on a small table. That
    check is skipped where there is no RFC cache, as in CI; these run
    everywhere, so a hole in the comparison is caught before a push too."""

    ENTRIES = [("1.", "Introduction"), ("2.", "Details"), ("2.1.", "More"),
               ("3.", "Later"), (None, "Acknowledgements")]
    HEADINGS = {"1.": "Introduction", "2.": "Details", "2.1.": "More", "3.": "Later"}
    BARE = ["Acknowledgements", "Authors' Addresses"]

    def without(self, *tokens):
        """ENTRIES minus the numbered entries for `tokens`."""
        return [e for e in self.ENTRIES if e[0] not in tokens]

    def test_a_table_that_lists_every_heading_exactly_has_no_disagreements(self):
        self.assertEqual(disagreements(self.ENTRIES, self.HEADINGS, self.BARE), [])

    def test_a_dropped_entry_is_reported(self):
        self.assertEqual(disagreements(self.without("2.1."), self.HEADINGS, self.BARE),
                         ["2.1. is a heading of the body, but is not printed"])

    def test_a_dropped_entry_is_reported_beside_an_allowed_one(self):
        # 3. is the RFC's own omission and allowed; 2.1. is not covered by it.
        entries = self.without("2.1.", "3.")
        self.assertEqual(disagreements(entries, self.HEADINGS, self.BARE, {"3."}),
                         ["2.1. is a heading of the body, but is not printed"])

    def test_an_entry_that_is_no_heading_is_reported(self):
        self.assertEqual(disagreements(self.ENTRIES + [("9.", "Nowhere")],
                                       self.HEADINGS, self.BARE),
                         ["9. is printed, but is not a heading of the body"])

    def test_a_title_that_differs_from_the_heading_is_reported(self):
        entries = self.without("2.") + [("2.", "Somewhere Else")]
        self.assertEqual(disagreements(entries, self.HEADINGS, self.BARE),
                         ["2. is printed as 'Somewhere Else', the heading reads 'Details'"])

    def test_an_unnumbered_entry_that_is_no_heading_is_reported(self):
        self.assertEqual(disagreements(self.ENTRIES + [(None, "Appendix")],
                                       self.HEADINGS, self.BARE),
                         ["'Appendix' is printed, but is not a heading of the body"])

    def test_a_heading_the_rfc_does_not_list_is_accepted_once_it_is_named(self):
        entries = self.without("3.")
        self.assertEqual(disagreements(entries, self.HEADINGS, self.BARE),
                         ["3. is a heading of the body, but is not printed"])
        self.assertEqual(disagreements(entries, self.HEADINGS, self.BARE, {"3."}), [])

    def test_an_exception_that_went_stale_is_reported(self):
        # The table prints the heading after all: the exception must go.
        self.assertEqual(disagreements(self.ENTRIES, self.HEADINGS, self.BARE, {"3."}),
                         ["3. is in the list of unlisted headings, but is printed"])


@unittest.skipUnless(any(pathlib.Path(rfc_tool.CACHE_DIR).glob("rfc*.txt")),
                     "no RFC cache (tools/rfcs/cache/ is gitignored)")
class CachedRfcs(unittest.TestCase):
    """Every RFC in the local cache: what `toc` prints is the body's list of
    headings, in both directions, save for headings the RFC's own table
    leaves out (UNLISTED_HEADINGS). An RFC known to have no table must say
    so; every other must have one."""

    def test_every_entry_is_a_heading_and_every_heading_an_entry(self):
        for path in sorted(rfc_tool.CACHE_DIR.glob("rfc*.txt")):
            with self.subTest(rfc=path.name):
                number = int(re.match(r"rfc(\d+)\.txt", path.name).group(1))
                code, out, message = run_toc(number)
                if path.name in RFCS_WITHOUT_A_TABLE:
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn('no "Table of Contents" heading', message)
                    continue
                self.assertEqual(code, 0, message)
                lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                toc = out.splitlines()
                self.assertTrue(toc, "toc prints nothing")
                tokens, bare = headings_of(lines)
                self.assertEqual(
                    disagreements(entries_of(toc), tokens, bare,
                                  UNLISTED_HEADINGS.get(path.name, frozenset())), [])


class Fetch(unittest.TestCase):
    """CI fetches the manifest before the cached-RFC test runs. A fetch that
    only printed its errors would leave that test to run on whatever arrived,
    so a failed download is a failed command."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cache = pathlib.Path(tmp.name) / "cache"
        cache.mkdir()
        for name in ("CACHE_DIR", "INDEX_PATH", "RFC_URL_TEMPLATE"):
            self.addCleanup(setattr, rfc_tool, name, getattr(rfc_tool, name))
        rfc_tool.CACHE_DIR = cache
        rfc_tool.INDEX_PATH = cache / "index.json"

    def fetch(self, *argv):
        """(exit code, stdout, exit message) of `fetch` in this process; the
        code is None when it did not exit."""
        out, code, message = io.StringIO(), None, ""
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                rfc_tool.main(["fetch", *argv])
            except SystemExit as e:
                code, message = exit_status(e.code)
        return code, out.getvalue(), message

    def test_a_failed_download_exits_nonzero(self):
        # A URL no opener knows: no network is needed to make it fail.
        rfc_tool.RFC_URL_TEMPLATE = "urn:byoio:{number}"
        code, out, message = self.fetch(str(NUMBER))
        self.assertEqual(code, 1)
        self.assertIn(f"RFC {NUMBER}: error:", out)
        self.assertEqual(message, "1 of 1 RFC(s) could not be fetched (see above).\n")
        self.assertEqual(list(rfc_tool.CACHE_DIR.iterdir()), [])

    def test_the_exit_message_counts_the_failures(self):
        rfc_tool.RFC_URL_TEMPLATE = "urn:byoio:{number}"
        code, _, message = self.fetch(str(NUMBER), str(NUMBER + 1))
        self.assertEqual((code, message),
                         (1, "2 of 2 RFC(s) could not be fetched (see above).\n"))

    def test_a_cached_rfc_is_not_a_failure(self):
        (rfc_tool.CACHE_DIR / f"rfc{NUMBER}.txt").write_text("Example\n", encoding="utf-8")
        code, out, message = self.fetch(str(NUMBER))
        self.assertEqual((code, out, message), (None, f"RFC {NUMBER}: cached\n", ""))

    def server_answers(self, status, serves=()):
        """Make every download raise an HTTP error of `status`, except the RFC
        numbers in `serves`, which are served. Returns the URLs asked for."""
        asked = []

        class Response:
            def read(self):
                return b"Example\n"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def urlopen(request, timeout):
            asked.append(request.full_url)
            if any(request.full_url.endswith(f"rfc{n}.txt") for n in serves):
                return Response()
            raise urllib.error.HTTPError(request.full_url, status, "Not Found", {}, None)

        self.addCleanup(setattr, rfc_tool.urllib.request, "urlopen", rfc_tool.urllib.request.urlopen)
        rfc_tool.urllib.request.urlopen = urlopen
        return asked

    def test_an_http_error_is_reported_for_both_kinds_of_document(self):
        # The RFC Editor's answer to a number that is not an RFC's, and the
        # IETF archive's to a draft it does not keep. An HTTPError is not a
        # URLError, which is the branch the tests above take.
        for key, line, what in ((str(NUMBER), f"RFC {NUMBER}", "RFC(s)"),
                                (DRAFT, DRAFT, "document(s)")):
            with self.subTest(key=key):
                asked = self.server_answers(404)
                code, out, message = self.fetch(key)
                self.assertEqual((code, out, message),
                                 (1, f"{line}: error: HTTP 404\n",
                                  f"1 of 1 {what} could not be fetched (see above).\n"))
                self.assertEqual([url.rsplit("/", 1)[1] for url in asked],
                                 [f"rfc{NUMBER}.txt"] if key == str(NUMBER) else [f"{DRAFT}.txt"])
                self.assertEqual(list(rfc_tool.CACHE_DIR.iterdir()), [])

    def test_the_rest_are_fetched_after_an_http_error(self):
        # `fetch --all` is where an HTTP error is met: one document the server
        # refuses is counted, and the ones after it are still downloaded.
        asked = self.server_answers(404, serves=(NUMBER + 1,))
        code, out, message = self.fetch(str(NUMBER), str(NUMBER + 1))
        self.assertEqual((code, out, message),
                         (1, f"RFC {NUMBER}: error: HTTP 404\nRFC {NUMBER + 1}: fetched\n",
                          "1 of 2 RFC(s) could not be fetched (see above).\n"))
        self.assertEqual([url.rsplit("/", 1)[1] for url in asked],
                         [f"rfc{NUMBER}.txt", f"rfc{NUMBER + 1}.txt"])
        self.assertEqual(sorted(path.name for path in rfc_tool.CACHE_DIR.iterdir()),
                         ["index.json", f"rfc{NUMBER + 1}.txt"])


DRAFT = "draft-ietf-example-mdns-01"
# A draft's first page as the IETF's plaintext renders it: the title block,
# then at every page break a footer, a form feed and the running header.
DRAFT_TEXT = (
    "\n\n\n"
    "MMUSIC                                                         Y. Fablet\n"
    "Internet-Draft                                                Apple Inc.\n"
    "\n"
    "1.  Agent\n"
    "\n"
    "   The agent MAY publish a random name.\n"
    "\n"
    "Fablet, et al.             Expires 8 June 2022                  [Page 1]\n"
    "\x0c\n"
    "Internet-Draft             mdns-ice-candidates             December 2021\n"
    "\n"
    "3.1.1.  Procedure\n"
    "\n"
    "   3.  Generate a unique mDNS hostname.\n"
)
DRAFT_LINES = DRAFT_TEXT.splitlines()
HOSTNAME_AT = next(i for i, line in enumerate(DRAFT_LINES, 1) if "unique mDNS hostname" in line)
PROCEDURE_AT = next(i for i, line in enumerate(DRAFT_LINES, 1) if line.startswith("3.1.1."))


class Drafts(unittest.TestCase):
    """A document the manifest names is an RFC's number or a draft's name.

    The tree attributes quotations to the mDNS candidates draft, and the
    quotation gate reads the cache that CI builds from the manifest, so the
    manifest has to be able to name a draft and `fetch` has to download one.
    """

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cache = pathlib.Path(tmp.name) / "cache"
        cache.mkdir()
        for name in ("CACHE_DIR", "INDEX_PATH", "MANIFEST_PATH", "DRAFT_URL_TEMPLATE"):
            self.addCleanup(setattr, rfc_tool, name, getattr(rfc_tool, name))
        rfc_tool.CACHE_DIR = cache
        rfc_tool.INDEX_PATH = cache / "index.json"
        rfc_tool.MANIFEST_PATH = cache / "manifest.json"

    def manifest(self, *entries):
        rfc_tool.MANIFEST_PATH.write_text(json.dumps(entries), encoding="utf-8")

    def cache_draft(self):
        (rfc_tool.CACHE_DIR / f"{DRAFT}.txt").write_text(DRAFT_TEXT, encoding="utf-8")

    def downloads(self):
        """Make every download succeed with the draft's text. Returns the URLs asked for."""
        asked = []

        class Response:
            def read(self):
                return DRAFT_TEXT.encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def urlopen(request, timeout):
            asked.append(request.full_url)
            return Response()

        self.addCleanup(setattr, rfc_tool.urllib.request, "urlopen", rfc_tool.urllib.request.urlopen)
        rfc_tool.urllib.request.urlopen = urlopen
        return asked

    def run_tool(self, *argv):
        """(exit code, stdout, stderr) of a command in this process."""
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rfc_tool.main(list(argv))
            except SystemExit as e:
                code, message = exit_status(e.code)
                err.write(message)
        return code, out.getvalue(), err.getvalue()

    def test_the_manifest_names_a_draft_by_its_file_name(self):
        self.manifest({"number": 4122, "note": "uuid"}, {"draft": DRAFT, "note": "mdns"})
        self.assertEqual([(e.key, e.note) for e in rfc_tool.load_manifest()],
                         [(4122, "uuid"), (DRAFT, "mdns")])

    def test_an_entry_that_names_neither_a_number_nor_a_draft_is_refused(self):
        for entry in ({"note": "nothing"}, {"number": 8445, "draft": DRAFT}):
            self.manifest(entry)
            code, _, err = self.run_tool("fetch", "--all")
            self.assertEqual((code, "names either a number or a draft" in err), (1, True), entry)

    def test_fetch_all_downloads_what_the_manifest_names(self):
        self.manifest({"number": 4122}, {"draft": DRAFT})
        (rfc_tool.CACHE_DIR / "rfc4122.txt").write_text("Example\n", encoding="utf-8")
        asked = self.downloads()
        code, out, err = self.run_tool("fetch", "--all")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"RFC 4122: cached\n{DRAFT}: fetched\n")
        self.assertEqual(asked, [f"https://www.ietf.org/archive/id/{DRAFT}.txt"])
        self.assertEqual((rfc_tool.CACHE_DIR / f"{DRAFT}.txt").read_text(encoding="utf-8"), DRAFT_TEXT)

    def test_a_draft_by_hand_downloads_from_the_ietf_archive(self):
        asked = self.downloads()
        code, out, _ = self.run_tool("fetch", DRAFT)
        self.assertEqual((code, out), (0, f"{DRAFT}: fetched\n"))
        self.assertEqual(asked, [f"https://www.ietf.org/archive/id/{DRAFT}.txt"])

    def test_a_failed_draft_download_exits_and_counts_documents(self):
        rfc_tool.DRAFT_URL_TEMPLATE = "urn:byoio:{draft}"  # no opener knows it: no network needed
        code, out, err = self.run_tool("fetch", DRAFT)
        self.assertEqual(code, 1)
        self.assertIn(f"{DRAFT}: error:", out)
        self.assertEqual(err, "1 of 1 document(s) could not be fetched (see above).\n")
        self.assertEqual(list(rfc_tool.CACHE_DIR.iterdir()), [])

    def test_a_draft_is_read_by_its_name(self):
        self.cache_draft()
        code, out, err = self.run_tool("grep", DRAFT, "unique mDNS", "-C", "0")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"{HOSTNAME_AT:>6}>    3.  Generate a unique mDNS hostname.\n")
        code, out, err = self.run_tool("section", DRAFT, "3.1.1")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "3.1.1.  Procedure\n\n   3.  Generate a unique mDNS hostname.\n")

    def test_the_running_header_and_footer_of_a_draft_are_not_its_text(self):
        self.cache_draft()
        code, out, _ = self.run_tool("grep", DRAFT, "Procedure", "-C", "2")
        self.assertEqual(code, 0)
        self.assertNotIn("December 2021", out)
        self.assertNotIn("[Page 1]", out)
        self.assertFalse(any("\x0c" in line for line in out.splitlines()))
        # and what is printed keeps the line numbers of the file
        # What is printed is the context, as the file numbers its lines, less the
        # page break's form feed.
        def shown(n):
            if rfc_tool.is_boilerplate(DRAFT_LINES[n - 1]):
                return ""
            arrow = ">" if n == PROCEDURE_AT else " "
            return f"{n:>6}{arrow} {DRAFT_LINES[n - 1]}\n"

        self.assertEqual(out, "".join(shown(n) for n in range(PROCEDURE_AT - 2, PROCEDURE_AT + 3)))

    def test_a_section_a_draft_does_not_have_names_the_draft(self):
        self.cache_draft()
        code, _, err = self.run_tool("section", DRAFT, "9")
        self.assertEqual((code, err), (1, f"Section 9 not found in {DRAFT}.\n"))

    def test_an_uncached_draft_is_reported_by_name(self):
        code, _, err = self.run_tool("grep", DRAFT, "x")
        self.assertEqual((code, err), (1, f"{DRAFT} is not cached. Run: rfc_tool.py fetch {DRAFT}\n"))

    def test_search_covers_cached_drafts_and_names_them(self):
        self.cache_draft()
        (rfc_tool.CACHE_DIR / "rfc4122.txt").write_text("Nothing here.\n", encoding="utf-8")
        code, out, err = self.run_tool("search", "unique mDNS")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"{DRAFT}:{HOSTNAME_AT}: 3.  Generate a unique mDNS hostname.\n")
        code, out, _ = self.run_tool("search", "unique mDNS", "4122")
        self.assertEqual(out, "No matches for 'unique mDNS' in 1 cached RFC(s).\n")
        code, out, _ = self.run_tool("search", "nothing", "4122", DRAFT)
        self.assertEqual(out, "RFC 4122:1: Nothing here.\n")

    def test_list_shows_a_cached_draft_with_its_note(self):
        self.cache_draft()
        self.manifest({"draft": DRAFT, "note": "mDNS candidates in ICE"})
        code, out, err = self.run_tool("list")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"{DRAFT}  {len(DRAFT_LINES):>5} lines  (Internet-Draft)  -- mDNS candidates in ICE\n")

    def test_the_help_is_built_wherever_the_manifest_is(self):
        # The help names the manifest's path relative to the repository. It is
        # built each time the parser is, and must not depend on the manifest
        # being under the repository: here the tool is placed where the test's
        # manifest is not below it, wherever this test itself runs.
        self.addCleanup(setattr, rfc_tool, "SCRIPT_DIR", rfc_tool.SCRIPT_DIR)
        rfc_tool.SCRIPT_DIR = pathlib.Path(tempfile.gettempdir()) / "elsewhere" / "tools"
        self.manifest({"number": 4122})
        code, out, err = self.run_tool("fetch", "--help")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("--all", out)

    def test_a_name_that_is_neither_a_number_nor_a_draft_is_a_usage_error(self):
        for argv in (["grep", "RFC 8445", "x"], ["fetch", "not-a-draft"]):
            code, _, err = self.run_tool(*argv)
            self.assertEqual((code, "is neither an RFC number nor a draft's name" in err), (2, True), argv)


if __name__ == "__main__":
    unittest.main()
