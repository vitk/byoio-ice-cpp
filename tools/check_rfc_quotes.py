#!/usr/bin/env python3
"""check_rfc_quotes.py -- a phrase quoted next to an RFC citation is in that RFC.

A comment or a paragraph that cites an RFC and puts a phrase of it in double
quotes is making a claim the reader cannot check without opening the RFC:
that these are its words. The self-review after v0.17.0 found fourteen that
were not -- a clause dropped here, a MUST added there, a sentence assembled
from two paragraphs. This reads the comments and documents of the tree the
way a reader does, finds each quoted phrase that sits in a block citing an
RFC, and requires the phrase to be in that RFC's text, word for word.

    python3 tools/check_rfc_quotes.py           # the tree
    python3 tools/check_rfc_quotes.py selftest  # the gate, on files it writes
    python3 tools/check_rfc_quotes.py control   # the tree, with quotations broken

What is a quotation: text in ASCII double quotes, three words or more, in
-- a C++ comment: a run of // lines (a blank // line among them does not
   end it), or one /* */ block; a trailing comment is a block of its own;
-- a Python comment, or a docstring;
-- a # comment of a YAML, shell or CMake file;
-- Markdown prose: a paragraph, a list item, a table row, a heading or a
   blockquote (code, fenced, indented or inline, is not prose, nor is an
   HTML comment; inline code is taken a line at a time, so a code span
   broken over two lines is read).
A shorter phrase is a term or a name. So, by convention, is anything in
backticks or in single quotes: a comment that mentions a phrase -- a test's
name, what an old comment said, a sentence of another document -- marks it
with single quotes, and the gate does not read it as a quotation.

What attributes it: the block names an RFC (RFC 8445, on one line or across
a wrap) or a draft by its file name, and the phrase must be in one of those.
Or the block has a section reference (§6.1.2) and names nothing: then the
phrase must be in some cached document.

Matching is word for word and letter for letter, and forgives the RFC's own
layout: line wraps; page headers, footers and form feeds; a hyphen, and the
marks of a quote inside the quotation ('Port overloading' for "Port
overloading"); typographic dashes and quotes. An elision in the phrase
('[...]', '...', '…') is checked piece by piece. Two things a quotation
takes from the sentence it sits in are forgiven too: the case of its first
letter, and a full stop that ends it where the RFC goes on. No other case
is: 'MUST' and 'must' are different requirements.

It does not check that the section cited is the one holding the phrase;
rfc_tool.py section does that by hand.

Exit 0: every quotation is in its RFC. Exit 1: at least one is not, each
reported as path:line with the RFC and the phrase, and what helps fix it:
the piece of an elision that is missing, the RFC's own wording where it has
the phrase in another case, the document that has it. Exit 2: the run proved
nothing -- a document that is cited next to a quotation and is not cached
(fetch it: tools/rfc_tool.py fetch NNNN, and name it in
tools/rfcs/manifest.json), no cache, or fewer quotations than --min.
"""
import argparse
import ast
import io
import os
import re
import shutil
import sys
import tempfile
import tokenize
from collections import namedtuple
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CACHE_DIR = REPO / "tools/rfcs/cache"
SKIP_DIRS = {".git", "tmp", "third_party", "build"}
SOURCE_SUFFIXES = (".hpp", ".cpp", ".h", ".cc", ".cxx", ".c", ".py", ".md", ".yml", ".yaml", ".sh", ".cmake", ".in")
HASH_SUFFIXES = (".yml", ".yaml", ".sh", ".cmake", ".in")
HASH_NAMES = {"CMakeLists.txt"}
MIN_WORDS = 3
PIECE_MIN_WORDS = 2
BROKEN_WORD = " xxqz"  # what the control inserts into a quotation it breaks

# ---- the RFC texts ----

LOOSE = re.compile(r"-\s*|['\"]")
# Page headers and footers would otherwise sit inside a sentence that spans
# a page break. An RFC runs `RFC 8445   ICE   July 2018` at the top of a
# page and `[Page 46]` at its foot; a draft runs the first line of its title
# block with the month, and the same kind of footer, around a form feed.
PAGE_JUNK = re.compile(r"^\S.*\[Page \d+\]\s*$|^RFC \d{4}\s+\S.*\d{4}\s*$"
                       r"|^Internet-Draft\s+\S.*\d{4}\s*$|^\x0c$", re.M)


def fold(text):
    """Line wraps and runs of blanks become one space."""
    return re.sub(r"\s+", " ", text).strip()


class Document:
    """One cached text, in the forms a quotation is looked for in."""

    def __init__(self, label, raw):
        self.label = label
        text = PAGE_JUNK.sub("", raw)
        self.plain = fold(text)
        # a hyphen is not compared at all (so a word the RFC breaks at a line end
        # is one word), and neither is how a quote inside the
        # quotation is marked: the RFC writes behavior of "Port overloading",
        # and a quotation in a comment may have to write 'Port overloading'
        self.loose = LOOSE.sub("", self.plain)
        self.lower = self.plain.lower()

    def has(self, phrase):
        """Is the phrase in the document? Two things a quotation takes from the sentence it sits
        in are forgiven: the case of its first letter, and a full stop that ends it."""
        forms = [phrase, first_case_flipped(phrase)]
        if phrase.endswith("."):
            forms.append(phrase[:-1])
        return any(self.has_exactly(p) for p in forms)

    def has_exactly(self, phrase):
        return phrase in self.plain or LOOSE.sub("", phrase) in self.loose

    def wording(self, lower_phrase):
        """The RFC's own text where it has the phrase in another case, else None."""
        at = self.lower.find(lower_phrase)
        return self.plain[at:at + len(lower_phrase)] if at >= 0 else None


def load_documents(cache_dir):
    """{label: Document} of the cached texts: an RFC is "RFC NNNN", a draft is its file name."""
    docs = {}
    if cache_dir.is_dir():
        for path in sorted(cache_dir.glob("*.txt")):
            m = re.fullmatch(r"rfc(\d+)", path.stem)
            label = f"RFC {m.group(1)}" if m else path.stem
            docs[label] = Document(label, path.read_text(errors="replace"))
    return docs


# ---- quotations and citations ----

DASHES = {"\u2014": "--", "\u2013": "-", "\u2019": "'", "\u201c": '"', "\u201d": '"'}
ELISION = re.compile(r"\[\.{3}\]|…|\.\.\.")
# "RFC" and its number may be split by a line wrap in a Markdown paragraph.
RFC_LIST = re.compile(r"\bRFCs?\s*((?:\d{4}(?:\s*(?:,|/|and|or|&)\s*)?)+)")
DRAFT = re.compile(r"\bdraft-[a-z0-9]+(?:-[a-z0-9]+)*-\d{2}\b")
SECTION = re.compile(r"§|\bSections?\s+\d")


DECORATION = re.compile(r"\n\s*(?://|#|\*) ?")


def readable(raw, kind):
    """A quotation as the reader sees it: the comment marks of the lines it wraps over are not in it."""
    return DECORATION.sub(" ", raw) if kind in ("cpp", "py", "hash") else raw


def normalize(phrase):
    """A quotation as the RFC texts are compared: ASCII marks, blanks folded."""
    for curly, ascii_ in DASHES.items():
        phrase = phrase.replace(curly, ascii_)
    return fold(phrase)


def first_case_flipped(phrase):
    """The phrase with its first letter in the other case: a quotation that starts
    mid-sentence takes the case of the sentence it is written in."""
    at = re.search(r"[A-Za-z]", phrase)
    if not at:
        return phrase
    return phrase[:at.start()] + phrase[at.start()].swapcase() + phrase[at.start() + 1:]


def words_of(phrase):
    """The words of a phrase: a number, a section sign or a punctuation mark is not one."""
    return re.findall(r"[A-Za-z][A-Za-z0-9']*", phrase)


def pieces_of(phrase):
    """What an elision leaves: the parts between its marks, each long enough to look for."""
    parts = [normalize(p).strip(" .,;:") for p in ELISION.split(phrase)]
    return [p for p in parts if len(words_of(p)) >= PIECE_MIN_WORDS]


def found_in(phrase, doc):
    """(found, missing pieces): is the phrase in the document, piece by piece if it has an
    elision? `missing` is None for a phrase without an elision."""
    if doc.has(phrase):
        return True, []
    if not ELISION.search(phrase):
        return False, None
    missing = [p for p in pieces_of(phrase) if not doc.has(p)]
    return not missing, missing


def lookup_forms(phrase):
    """The phrase with, and without, the full stop that may end it (has() forgives that stop)."""
    return [phrase, phrase[:-1]] if phrase.endswith(".") else [phrase]


def hints_for(phrase, docs, labels, pieces=()):
    """What helps fix a quotation that is not in its RFC: the piece of it that is missing,
    the RFC's own wording where it has the phrase in another case, a document that has it."""
    hints = []
    if pieces:
        hints.append(f"a piece of the quotation is not in the RFC: '{pieces[0]}'")
    for label in labels:
        doc = docs.get(label)
        if doc is None:
            continue
        wording = next((w for f in lookup_forms(phrase.lower()) if (w := doc.wording(f))), None)
        if wording and wording.rstrip(".") != phrase.rstrip("."):
            hints.append(f'{label} has it in another case: "{wording}"')
    elsewhere = [l for l, d in docs.items() if l not in labels and d.has(phrase)]
    if elsewhere:
        hints.append(f"it is in {', '.join(elsewhere[:4])}, not in the one cited")
    return hints


# ---- the blocks a reader reads ----

# path, start (offset of text in the file), text, kind
Unit = namedtuple("Unit", "path start text kind")


def quote_chunks(text):
    """The block's text in pieces within which double quotes pair up.

    A line with an odd number of quotes has one that wraps onto the next line
    (or is unbalanced); it is joined to the line after it.
    """
    chunk, open_ = [], False
    for line in text.split("\n"):
        chunk.append(line)
        open_ = (open_ != (line.count('"') % 2 == 1))
        if not open_:
            yield "\n".join(chunk)
            chunk = []
    if chunk:
        yield "\n".join(chunk)


def quotations(text):
    """(offset, phrase) of each double-quoted phrase, in file order."""
    out, base = [], 0
    for chunk in quote_chunks(text):
        for m in re.finditer(r'"([^"]+)"', chunk):
            out.append((base + m.start(1), m.group(1)))
        base += len(chunk) + 1
    return out


def cited_by(text):
    """(labels, has a section reference): the documents the block names."""
    labels = []
    for m in RFC_LIST.finditer(text):
        labels += [f"RFC {n}" for n in re.findall(r"\d{4}", m.group(1))]
    labels += DRAFT.findall(text)
    return list(dict.fromkeys(labels)), bool(SECTION.search(text))


def group_runs(path, spans, text, kind):
    """Units from comment spans: consecutive whole-line comments are one unit, a trailing one is its own."""
    units, run = [], None
    for start, end, whole_line in spans:
        if whole_line and run and not text[run[1]:start].strip():
            run = (run[0], end)
            continue
        if run:
            units.append(Unit(path, run[0], text[run[0]:run[1]], kind))
            run = None
        if whole_line:
            run = (start, end)
        else:
            units.append(Unit(path, start, text[start:end], kind))
    if run:
        units.append(Unit(path, run[0], text[run[0]:run[1]], kind))
    return units


# -- C/C++: comments are found the way the compiler finds them, outside literals --

RAW_PREFIX = re.compile(r"(?:\b(?:u8|u|U|L)?R)$")
DIGITS = frozenset("0123456789")


def cpp_comment_spans(text):
    """(start, end) of each comment; what is inside a string or character literal is not one."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            yield i, end
            i = end
        elif c == "/" and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            yield i, end
            i = end
        elif c == '"' and RAW_PREFIX.search(text[:i]):
            # a raw string literal, R"delim( ... )delim": the quotes inside are content
            m = re.compile(r'"([^( \t\n]*)\(').match(text, i)
            end = text.find(f"){m.group(1)}\"", m.end()) if m else -1
            i = n if end < 0 else end + len(m.group(1)) + 2
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif c == "'" and i > 0 and text[i - 1] in DIGITS and text[i + 1:i + 2] in DIGITS:
            i += 1  # a digit separator (10'000) is not a character literal
        elif c == "'":
            end = text.find("'", i + 1)
            end = n if end < 0 else end + 1
            i = end
        else:
            i += 1


def cpp_units(path, text):
    spans, pos = [], 0
    for start, end in cpp_comment_spans(text):
        line_start = text.rfind("\n", 0, start) + 1
        if text.startswith("//", start) and not text[line_start:start].strip():
            spans.append((start, end, True))
        else:
            spans.append((start, end, False))
    return group_runs(path, spans, text, "cpp")


# -- # comments of YAML, shell and CMake: outside quoted scalars --

def hash_comment_at(line):
    """Where a # comment starts on this line, or -1."""
    quote = None
    for i, c in enumerate(line):
        if quote:
            quote = None if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return i
    return -1


def hash_units(path, text):
    spans, pos = [], 0
    for line in text.split("\n"):
        at = hash_comment_at(line)
        if at >= 0:
            spans.append((pos + at, pos + len(line), not line[:at].strip()))
        pos += len(line) + 1
    return group_runs(path, spans, text, "hash")


# -- Python: comments and docstrings; the tokenizer tells a comment from a string --

def line_starts(text):
    starts, pos = [0], 0
    for line in text.split("\n")[:-1]:
        pos += len(line) + 1
        starts.append(pos)
    return starts


def python_units(path, text):
    offsets, lines = line_starts(text), text.split("\n")

    def whole_line(row, col):
        return not lines[row - 1][:col].strip()

    spans = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                (row, col), (end_row, end_col) = tok.start, tok.end
                spans.append((offsets[row - 1] + col, offsets[end_row - 1] + end_col, whole_line(row, col)))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        pass
    units = group_runs(path, spans, text, "py")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return units
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if not isinstance(body, list) or not body:
            continue
        first = body[0]
        if not (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)):
            continue
        lit = first.value
        start = offsets[lit.lineno - 1] + lit.col_offset
        start += len(re.match(r"[A-Za-z]*", text[start:]).group(0)) + 3  # past the opening delimiter
        end = offsets[lit.end_lineno - 1] + lit.end_col_offset - 3  # before the closing one
        units.append(Unit(path, start, text[start:end], "pydoc"))
    return sorted(units, key=lambda u: u.start)


# -- Markdown: prose outside code --

FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
HEADING_OR_ROW = re.compile(r"^\s{0,3}(?:#{1,6}\s|\|)")
LIST_ITEM = re.compile(r"^\s{0,3}(?:[-*+]\s|\d{1,9}[.)]\s)")
BLOCKQUOTE = re.compile(r"^\s{0,3}>")
HTML_START = re.compile(r"<!--(?!.*-->)")  # an HTML comment that does not close on its own line
HTML_ONE_LINE = re.compile(r"<!--.*?-->")
HTML_END = "-->"
INLINE_CODE = re.compile(r"(`+)(.+?)\1")


def blank_inline_code(text):
    """Inline code replaced by blanks of the same length, so offsets still point into the file."""
    return INLINE_CODE.sub(lambda m: " " * len(m.group(0)), text)


def markdown_units(path, text):
    """The prose blocks of a Markdown file, as (start, end) slices of its text.

    A block is a paragraph, a list item with the lines that continue it, a
    heading, a table row or a blockquote. Fenced code, indented code and HTML
    comments are not prose; inline code is dealt with where the block is read.
    """
    units, fence, run = [], None, None
    prose = False  # was the line above a prose line: indented code cannot continue a paragraph
    quoted = False  # was the line above a blockquote line: "> a\n b" is one blockquote
    pos = 0

    def flush():
        nonlocal run
        if run:
            units.append(Unit(path, run[0], text[run[0]:run[1]], "md"))
            run = None

    for line in text.split("\n"):
        line = HTML_ONE_LINE.sub(lambda m: " " * len(m.group(0)), line)  # blanks: offsets stay true
        m = FENCE.match(line)
        is_prose = False
        if fence == HTML_END:
            if HTML_END in line:
                fence = None
        elif fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(2).strip():
                fence = None
        elif m:
            flush()
            fence = m.group(1)
        elif HTML_START.search(line):
            flush()
            fence = HTML_END if HTML_END not in line else None
        elif not line.strip():
            flush()
        elif len(line) - len(line.lstrip(" ")) >= 4 and not prose and not LIST_ITEM.match(line):
            flush()  # an indented code block
        elif HEADING_OR_ROW.match(line):
            flush()
            units.append(Unit(path, pos, line, "md"))
            is_prose = True
        else:
            starts = run is None or LIST_ITEM.match(line) or (BLOCKQUOTE.match(line) and not quoted)
            if starts:
                flush()
                run = (pos, pos + len(line))
            else:
                run = (run[0], pos + len(line))
            quoted = BLOCKQUOTE.match(line) is not None
            is_prose = True
        if not is_prose:
            quoted = False
        prose = is_prose
        pos += len(line) + 1
    flush()
    return units


def units_of(path, text):
    if path.suffix in (".hpp", ".cpp", ".h", ".cc", ".cxx", ".c"):
        return cpp_units(path, text)
    if path.suffix == ".py":
        return python_units(path, text)
    if path.suffix in HASH_SUFFIXES or path.name in HASH_NAMES:
        return hash_units(path, text)
    if path.suffix == ".md":
        return markdown_units(path, text)
    return []


def source_files(root):
    """The files that can hold comments or prose, outside git, the scratch and the vendored trees."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("build"))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix in SOURCE_SUFFIXES or path.name in HASH_NAMES:
                if not path.is_symlink():
                    yield path


# ---- the check ----

def count(n, noun):
    return f"{n} {noun}{'' if n == 1 else 's'}"


class Finding:
    """A quotation that is not in the RFC its block cites, with what helps fix it."""

    def __init__(self, where, names, phrase, hints):
        self.where, self.names, self.phrase, self.hints = where, names, phrase, hints


def scan(root, cache_dir, minimum=1, out=sys.stdout, verbose=False):
    """Check the tree under `root` against the cached texts.

    (exit status, findings, accepted quotations): the status is as in the module
    docstring; an accepted quotation is (path, unit, offset, raw phrase).
    """
    docs = load_documents(cache_dir)
    if not docs:
        print(f"check_rfc_quotes.py: no cached text under {cache_dir}; nothing was checked. "
              "Run: python3 tools/rfc_tool.py fetch --all", file=out)
        return 2, [], []
    findings, passed, uncached = [], [], []
    checked = blocks = 0
    for path in source_files(root):
        text = path.read_text(errors="replace")
        rel = path.relative_to(root).as_posix()
        for unit in units_of(path, text):
            body = blank_inline_code(unit.text) if unit.kind == "md" else unit.text
            labels, has_section = cited_by(body)
            quotes = [(o, q) for o, q in quotations(body)
                      if len(words_of(normalize(readable(q, unit.kind)))) >= MIN_WORDS]
            if not quotes or not (labels or has_section):
                continue
            anywhere = not labels  # a section reference and no document: any cached one
            if anywhere:
                labels = list(docs)
            blocks += 1
            for offset, raw in quotes:
                phrase = normalize(readable(raw, unit.kind))
                line = text.count("\n", 0, unit.start + offset) + 1
                checked += 1
                verdicts = {label: found_in(phrase, docs[label]) for label in labels if label in docs}
                where = f"{rel}:{line}"
                if any(ok for ok, _ in verdicts.values()):
                    passed.append((path, unit, offset, raw))
                    if verbose:
                        print(f"ok    {where}: {', '.join(l for l, (ok, _) in verdicts.items() if ok)}: {phrase}",
                              file=out)
                elif not anywhere and any(label not in docs for label in labels):
                    uncached.append((next(l for l in labels if l not in docs), where, phrase))
                else:
                    # the document the phrase is nearest to (the one with the fewest pieces
                    # missing) is the one to say what is missing
                    missing = lambda m: len(m) if m else 1  # noqa: E731  (None: the whole phrase)
                    nearest = min(verdicts, key=lambda l: missing(verdicts[l][1])) if verdicts else None
                    pieces = verdicts[nearest][1] if nearest else None
                    names = "any cached document" if anywhere else ", ".join(labels)
                    findings.append(Finding(where, names, phrase, hints_for(phrase, docs, labels, pieces or ())))
    for f in findings:
        print(f'{f.where}: {f.names}: not in the RFC: "{f.phrase}"', file=out)
        for hint in f.hints:
            print(f"      ({hint})", file=out)
    for label, where, phrase in uncached:
        print(f'{where}: {label} is not cached; the quotation there could not be checked: "{phrase}"', file=out)
    print(f"{count(checked, 'quotation')} checked in {count(blocks, 'citing block')}, "
          f"{count(len(findings), 'quotation')} not in the RFCs they are attributed to, "
          f"{count(len(uncached), 'quotation')} not checkable (a cited RFC is not cached)", file=out)
    if findings:
        return 1, findings, passed
    if uncached:
        print("check_rfc_quotes.py: fetch the RFCs named above (tools/rfc_tool.py fetch NNNN) "
              "and add them to tools/rfcs/manifest.json", file=out)
        return 2, findings, passed
    if checked < minimum:
        print(f"check_rfc_quotes.py: {count(checked, 'quotation')} checked, fewer than the {minimum} "
              "this run must see; the run proved nothing", file=out)
        return 2, findings, passed
    return 0, findings, passed


# ---- selftest: a cache and a tree written here, with the verdict each must get ----

RFC_A = """\
Fake, et al.              Standards Track                   [Page 1]
RFC 9001                     Example One                     July 2020

1. Introduction

   The client SHOULD consider the transaction as failed, and it
   MUST NOT retry it. A client that re-
   ceives a 300 tries the alternate server

Fake, et al.              Standards Track                   [Page 2]
RFC 9001                     Example One                     July 2020

   before trying any other servers. The state is set to
   Waiting. Long-term allocations are refreshed. The client -- any
   client -- SHOULD wait for the answer.

2. Server

   The server answers with the same transaction it was sent.

3. NAT

   A NAT MUST NOT have a "Port assignment" behavior of "Port
   overloading".
"""
RFC_B = """\
Fake, et al.              Standards Track                   [Page 1]
RFC 9002                     Example Two                     July 2020

1. Server

   The server SHOULD reject the request.
"""
DRAFT_TEXT = """\


MMUSIC                                                         Y. Fablet
Internet-Draft                                                Apple Inc.

1. Agent

   The agent MAY publish a
   random name for each

Fablet, et al.             Expires 8 June 2022                  [Page 1]
\x0c
Internet-Draft             mdns-ice-candidates             December 2021

   host candidate.
"""
GOOD = "The client SHOULD consider the transaction as failed"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def selftest(out=sys.stdout):
    """Every situation the gate distinguishes, with the verdict it must get."""
    cases = []
    everything = {"rfc9001.txt": RFC_A, "rfc9002.txt": RFC_B, "draft-ietf-example-test-01.txt": DRAFT_TEXT}
    A = "src/a.cpp"

    def case(name, files, want_status, must=(), must_not=(), minimum=1, cached=everything):
        with tempfile.TemporaryDirectory() as d:
            root, cache = Path(d) / "tree", Path(d) / "cache"
            root.mkdir()
            cache.mkdir()
            for name_, text in cached.items():
                (cache / name_).write_text(text)
            for rel, text in files.items():
                _write(root / rel, text)
            buf = io.StringIO()
            status, findings, _ = scan(root, cache, minimum=minimum, out=buf)
            text = buf.getvalue()
        missing = [s for s in must if s not in text]
        present = [s for s in must_not if s in text]
        ok = status == want_status and not missing and not present
        cases.append(ok)
        print(f"selftest {'ok  ' if ok else 'FAIL'}  {name}: exit {status} (wanted {want_status})"
              + (f", output lacks {missing}" if missing else "") + (f", output has {present}" if present else ""),
              file=out)
        if not ok:
            print(text, file=out)

    # -- what is found and what is forgiven --
    case("a quotation as the RFC wrote it is in the RFC",
         {A: f'int x;\n// RFC 9001 §1: "{GOOD}, and it MUST NOT retry it."\n'}, 0,
         must=["1 quotation checked in 1 citing block, 0 quotations not in"], must_not=[A])
    case("a quotation wrapped over // lines is read whole, without the comment marks",
         {A: '// RFC 9001 §1: "The client SHOULD consider the\n// transaction as failed, and it MUST NOT retry it."\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("a quotation wrapped over the lines of a block comment loses their * marks",
         {A: '/*\n * RFC 9001 §1: "The client SHOULD consider\n * the transaction as failed."\n */\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("a quotation wrapped over # comment lines is read whole",
         {"t/a.yml": '# RFC 9001 §1: "The client SHOULD consider\n# the transaction as failed."\n'},
         0, must=["1 quotation checked"])
    case("a word the RFC hyphenates at a line end is one word",
         {A: '// RFC 9001 §1: "A client that receives a 300 tries the alternate server."\n'},
         0, must=["1 quotation checked"])
    case("a comment that wraps after a hyphen is read like the RFC's own hyphen",
         {A: '// RFC 9001 §1: "The state is set to Waiting. Long-\n// term allocations are refreshed."\n'},
         0, must=["1 quotation checked"])
    case("a sentence the RFC breaks across pages is forgiven",
         {A: '// RFC 9001 §1: "tries the alternate server before trying any other servers."\n'},
         0, must=["1 quotation checked"])
    case("a full stop that ends the quotation where the RFC goes on is forgiven",
         {A: '// RFC 9001 §1: "tries the alternate server."\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("the first letter takes the case of the sentence the quotation sits in",
         {A: '// RFC 9001 §1 says the client "the client SHOULD consider the transaction as failed"\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("a quote inside the quotation may be marked with single quotes",
         {A: "// RFC 9001 §3: \"A NAT MUST NOT have a 'Port assignment' behavior of 'Port overloading'.\"\n"},
         0, must=["1 quotation checked"], must_not=[A])
    case("typographic dashes and the ellipsis character are forgiven",
         {A: '// RFC 9001 §1: "The client — any client — SHOULD wait… for the answer."\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("an elision is checked piece by piece",
         {A: '// RFC 9001 §1: "The client SHOULD consider the transaction as failed [...] MUST NOT retry it."\n'},
         0, must=["1 quotation checked"], must_not=[A])

    # -- what is reported --
    case("a word the RFC does not have is reported at the line of the quotation",
         {A: '// RFC 9001 §1. The rule about\n// retrying:\n'
             '// "The client SHOULD consider the transaction as failed, and it MUST retry it."\n'},
         1, must=[f'{A}:3: RFC 9001: not in the RFC: "The client SHOULD consider the transaction '
                  'as failed, and it MUST retry it."'],
         must_not=["another case"])
    case("case is not forgiven, and the RFC's own wording is shown",
         {A: '// RFC 9001 §1: "The client should consider the transaction as failed."\n'},
         1, must=[f'{A}:1: RFC 9001: not in the RFC: "The client should consider the transaction as failed."',
                  '(RFC 9001 has it in another case: "The client SHOULD consider the transaction as failed")'])
    case("a piece of an elision that is not in the RFC is named",
         {A: '// RFC 9001 §1: "The client SHOULD consider the transaction as failed [...] MUST retry it."\n'},
         1, must=[f"{A}:1: RFC 9001: not in the RFC:",
                  "(a piece of the quotation is not in the RFC: 'MUST retry it')"])
    case("a misquotation in a block comment is reported",
         {A: '/*\n * RFC 9001 §1: "The client SHOULD consider this transaction as failed."\n */\n'},
         1, must=[f"{A}:2: RFC 9001: not in the RFC"])
    case("a misquotation in a # comment is reported",
         {"t/s.sh": '# RFC 9001 §1: "The client SHOULD consider this transaction as failed."\n'},
         1, must=["t/s.sh:1: RFC 9001: not in the RFC"])
    case("a quotation of three words is checked",
         {A: '// RFC 9001 §1: "the alternative server."\n'},
         1, must=[f'{A}:1: RFC 9001: not in the RFC: "the alternative server."'])

    # -- what attributes a quotation --
    case("a quoted phrase in a block that cites nothing is not checked",
         {A: '// The state "Waiting is what nobody here reports at all" is used.\n'}, 0,
         must=["0 quotations checked in 0 citing blocks"], must_not=["not in the RFC:"], minimum=0)
    case("a phrase of two words is a term, not a quotation",
         {A: '// RFC 9001 §1: "alternate server" is where the 300 points.\n'}, 0,
         must=["0 quotations checked in 0 citing blocks"], must_not=["not in the RFC:"], minimum=0)
    case("a section reference and no document: looked for in every cached one",
         {A: '// §1: "The server SHOULD reject the request."\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("a section reference and no document, in none of them: reported",
         {A: '// §1: "Nobody has ever written this sentence in any document."\n'},
         1, must=[f'{A}:1: any cached document: not in the RFC: "Nobody has ever written '
                  'this sentence in any document."'])
    case("the RFC named is the RFC checked, and the one holding the phrase is named",
         {A: '// RFC 9001 §1: "The server SHOULD reject the request."\n'},
         1, must=[f"{A}:1: RFC 9001: not in the RFC", "(it is in RFC 9002, not in the one cited)"])
    case("a draft is cited by its file name",
         {A: '// The mDNS candidates draft, draft-ietf-example-test-01, step 1: "The agent MAY publish a random name."\n'},
         0, must=["1 quotation checked in 1 citing block"], must_not=[A])
    case("a draft's sentence broken across its pages is forgiven",
         {A: '// draft-ietf-example-test-01 §1: "The agent MAY publish a random name for each host candidate."\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("two RFCs named: the quotation may be in either",
         {A: '// RFC 9001 and RFC 9002 §1: "The server SHOULD reject the request."\n'},
         0, must=["1 quotation checked"], must_not=[A])
    case("a citation split by a line wrap is read",
         {"doc/a.md": '- item citing RFC\n  9002 says "The server SHOULD reject the request."\n'},
         0, must=["1 quotation checked in 1 citing block"], must_not=["not in the RFC:"])
    case("a trailing comment is a block of its own, not part of the comment above it",
         {A: '// RFC 9001 §1: the rule.\n'
             'int retry = 0;  // "and this trailing phrase is in no document at all"\n'}, 0,
         must=["0 quotations checked in 0 citing blocks"], must_not=["trailing"], minimum=0)
    case("a run of // lines, a blank // line among them, is one block",
         {A: '// RFC 9001 §1: the first paragraph.\n//\n'
             f'// "{GOOD}, and it MUST NOT retry it." is the rule.\n'}, 0,
         must=["1 quotation checked in 1 citing block"], must_not=[A])
    case("a misquotation two // paragraphs below the citation is still in the block",
         {A: '// RFC 9001 §1: the first paragraph.\n//\n'
             '// "The client SHOULD consider this transaction as failed."\n'},
         1, must=[f"{A}:3: RFC 9001: not in the RFC"])

    # -- what is not a comment --
    case("string, raw string and character literals are not comments",
         {A: 'const char* s = "// RFC 9001 §1: \\"This phrase is in no document whatsoever\\"";\n'
             "char q = '\"';\n"
             'auto r = R"x(RFC 9001 §1: "and neither is this one, at all")x";\n'
             f'int ms = 10\'000;  // RFC 9001 §1: "{GOOD}."\n'}, 0,
         must=["1 quotation checked"], must_not=["whatsoever", "neither is this one"])
    case("Python: a string is not a comment; a # comment and a docstring are read",
         {"t/m.py": 'import re\n'
                    f'# RFC 9001 §1: "{GOOD}."\n'
                    "PAT = re.compile(r'# \"RFC 9001 §1: this string is not a comment at all\"')\n"
                    "DEF = \"RFC 9001 §1: and neither is this one, at all\"\n"
                    'def f():\n'
                    f'    """RFC 9001 §1: "{GOOD}."\n\n    Nothing quoted here.\n    """\n'}, 0,
         must=["2 quotations checked in 2 citing blocks"],
         must_not=["not in the RFC:", "string is not a comment", "neither is this one"])
    case("Python: a misquotation in a docstring is reported",
         {"t/m.py": 'def f():\n    """RFC 9001 §1: "The client SHOULD consider this transaction as failed."\n    """\n'},
         1, must=["t/m.py:2: RFC 9001: not in the RFC"])
    case("Python: a misquotation in a docstring paragraph is reported at its line",
         {"t/m.py": 'def f():\n    """RFC 9001 §1.\n\n'
                    '    "The client SHOULD consider this transaction as failed."\n    """\n'},
         1, must=["t/m.py:4: RFC 9001: not in the RFC"])
    case("YAML and shell: a quoted scalar is not a comment; a # comment is",
         {".github/w.yml": 'run: echo "a scalar # RFC 9001 §1 says \"this phrase is in no document at all\" end"\n'
                           f'# RFC 9001 §1: "{GOOD}."\n',
          "t/s.sh": "#!/bin/sh\necho 'a scalar # RFC 9001 §1 says \"a quoted argument is not a comment here\" end'\n"
                    f'# RFC 9001 §1: "{GOOD}."\n'}, 0,
         must=["2 quotations checked"], must_not=["scalar", "quoted argument"])

    # -- Markdown --
    case("Markdown: fenced code, indented code and inline code are not prose",
         {"doc/a.md": 'Text (RFC 9001 §1).\n\n```cpp\n// RFC 9001 §1: "Inside a fence, in no document at all"\n```\n\n'
                      '    RFC 9001 §1: "Inside an indented block, in no document at all"\n\n'
                      '<!-- RFC 9001 §1: "Inside an HTML comment, in no document at all" -->\n\n'
                      '<!-- RFC 9001 §1: "Inside an HTML\ncomment, in no document at all"\n-->\n\n'
                      'A paragraph (RFC 9001 §1) with `inline code "and this phrase is in no document at all"`.\n'},
         0, must=["0 quotations checked in 0 citing blocks"], must_not=["not in the RFC:"], minimum=0)
    case("Markdown: a list item and a table row are blocks, reported at their lines",
         {"doc/a.md": '- item (RFC 9001 §1): "The client SHOULD consider the transaction as failed."\n'
                      '- item (RFC 9001 §1): "The client SHOULD consider this transaction as failed."\n'
                      '  wrapped, still the same item.\n\n'
                      '| Rule | RFC 9001 §1: "The client SHOULD consider the transaction as failed." |\n'
                      '|---|---|\n'
                      '| Bad | RFC 9001 §1: "The client SHOULD consider that transaction as failed." |\n'
                      '| Worse | RFC 9001 §1: "The client SHOULD consider no transaction as failed." |\n'}, 1,
         must=["doc/a.md:2: RFC 9001", "doc/a.md:7: RFC 9001", "doc/a.md:8: RFC 9001",
               "5 quotations checked in 5 citing blocks, 3 quotations not in"],
         must_not=["doc/a.md:1:", "doc/a.md:3:", "doc/a.md:4:", "doc/a.md:5:", "doc/a.md:6:"])
    case("Markdown: a paragraph before a blank line, and the last one of the file, are read",
         {"doc/a.md": 'RFC 9001 §1: "The client SHOULD consider this transaction as failed."\n\n'
                      'RFC 9001 §1: "The client SHOULD consider that transaction as failed."\n\n'
                      'RFC 9001 §1: "The client SHOULD consider no transaction as failed."\n'}, 1,
         must=["doc/a.md:1: RFC 9001", "doc/a.md:3: RFC 9001", "doc/a.md:5: RFC 9001",
               "3 quotations checked in 3 citing blocks, 3 quotations not in"])
    case("Markdown: a quotation wrapped over paragraph lines is read whole",
         {"doc/a.md": f'A paragraph (RFC 9001 §1) with "The client SHOULD\nconsider the transaction as failed." wrapped.\n'},
         0, must=["1 quotation checked in 1 citing block"], must_not=["not in the RFC:"])
    case("Markdown: a heading and a blockquote are blocks",
         {"doc/a.md": '## RFC 9001 §1 "The client SHOULD consider this transaction as failed."\n\n'
                      '> RFC 9001 §1: "The client SHOULD consider that transaction as failed."\n'
                      '> continued.\n\n'
                      'RFC 9001 §1 says nothing quoted.\n'}, 1,
         must=["doc/a.md:1: RFC 9001", "doc/a.md:3: RFC 9001", "2 quotations checked in 2 citing blocks"])
    case("Markdown: inline code is not prose, and the lines around it are",
         {"doc/a.md": 'RFC 9001 §1: "The client SHOULD consider this transaction as failed." '
                      'See `code "and this phrase is in no document at all"`.\n'}, 1,
         must=["doc/a.md:1: RFC 9001: not in the RFC", "1 quotation checked"],
         must_not=["in no document at all"])

    # -- the run as a whole --
    case("an RFC cited next to a quotation and not cached: the run proves nothing",
         {A: f'// RFC 9003 §1: "{GOOD}."\n'}, 2,
         must=[f"{A}:1: RFC 9003 is not cached; the quotation there could not be checked",
               "1 quotation not checkable (a cited RFC is not cached)"],
         must_not=["not in the RFC:"])
    case("an RFC cited without a quotation does not need the cache",
         {A: "// RFC 9003 §1 says nothing that is quoted here.\n"}, 0,
         must=["0 quotations checked"], must_not=["RFC 9003 is not cached"], minimum=0)
    case("one of two cited RFCs not cached: the cached one can clear a quotation, and only that",
         {A: f'// RFC 9003 and RFC 9001 §1: "{GOOD}."\n// RFC 9003 and RFC 9001 §1: "nobody wrote this one."\n'}, 2,
         must=[f'{A}:2: RFC 9003 is not cached; the quotation there could not be checked',
               "1 quotation not checkable (a cited RFC is not cached)"],
         must_not=[f"{A}:1:", "not in the RFC:"])
    case("no cache at all is not a pass", {A: "// anything\n"}, 2, cached={},
         must=["no cached text", "nothing was checked"])
    case("--min: fewer quotations than the run must see is not a pass",
         {A: f'// RFC 9001 §1: "{GOOD}."\n'}, 2, minimum=2,
         must=["1 quotation checked, fewer than the 2"], must_not=["0 quotations checked in"])
    case("--min met: the same tree passes", {A: f'// RFC 9001 §1: "{GOOD}."\n'}, 0, minimum=1,
         must=["1 quotation checked"])

    good = sum(cases)
    print(f"selftest: {good} of {len(cases)} cases as they must be", file=out)
    return 0 if good == len(cases) else 1


# ---- control: the real tree, with quotations the gate accepted, broken ----

# The ways the control breaks a quotation it was given (file offsets of the raw
# phrase). Each must leave the gate reporting the quotation, and nothing else.
def _insert_word(raw):
    return raw + BROKEN_WORD


def _change_case(raw):
    at = next((i for i, c in enumerate(raw) if i > 0 and c.islower()), 0)
    return raw[:at] + raw[at].upper() + raw[at + 1:] if at else raw


def _elide_a_piece(raw):
    return raw + " ... nobody wrote this piece"


BREAKS = (
    ("a word inserted", lambda raw: True, _insert_word),
    ("a letter's case changed", lambda raw: any(c.islower() for c in raw[1:]), _change_case),
    ("a piece hidden behind an elision", lambda raw: True, _elide_a_piece),
)


def _plain_paragraph(unit):
    """A Markdown block that is a paragraph: not a list item, a table row, a heading, a quote."""
    first = unit.text.lstrip()
    return not (LIST_ITEM.match(first) or HEADING_OR_ROW.match(first) or BLOCKQUOTE.match(first))


def _ends_at_a_blank_line(unit, text):
    """Is the block followed by a blank line, or by the end of the file?"""
    after = text[unit.start + len(unit.text):]
    return after in ("", "\n") or re.match(r"\n[ \t]*\n", after) is not None


# The kinds of block the control breaks a quotation in, and what each must be.
# A reader that drops one of them from the gate leaves the control too little to break.
KINDS = (
    ("md", "a Markdown paragraph", lambda unit, text: _plain_paragraph(unit) and _ends_at_a_blank_line(unit, text)),
    ("cpp", "a C++ comment", lambda unit, text: True),
    ("pydoc", "a Python docstring", lambda unit, text: True),
)


def control(root, cache_dir, gate=None, out=sys.stdout):
    """A copy of the tree with three accepted quotations broken, each in its own way.

    One quotation from each kind of block in KINDS -- a Markdown paragraph that
    ends at a blank line, a C++ comment, a Python docstring -- and one way of
    breaking per quotation: a word inserted, a letter's case changed, a piece
    hidden behind an elision. The gate must report exactly those three, at their
    lines and with the words they now have. A gate that reads too little of the
    tree to find the three is caught by that too.
    `gate` is the check put to the proof; it is this module's own unless another
    is passed.
    """
    gate = gate or scan
    clean = io.StringIO()
    status, findings, accepted = gate(root, cache_dir, out=clean)
    if status != 0 or findings or not accepted:
        print(f"control: the tree under {root} is not clean to begin with (exit {status}, "
              f"{len(findings)} reported, {len(accepted)} accepted); the control needs quotations "
              "the gate accepts", file=out)
        print(clean.getvalue(), file=out, end="")
        return 2
    sources = {}

    def source(path):
        if path not in sources:
            sources[path] = path.read_text()
        return sources[path]

    plan, files, left = [], set(), list(BREAKS)
    for kind, name_of_kind, suits in KINDS:
        for path, unit, offset, raw in accepted:
            if unit.kind != kind or path in files or not suits(unit, source(path)):
                continue
            if not left[0][1](raw):
                continue
            plan.append((path, unit, offset, raw, left.pop(0), name_of_kind))
            files.add(path)
            break
    with tempfile.TemporaryDirectory() as d:
        copy = Path(d) / "tree"
        copy.mkdir()
        for path in source_files(root):
            target = copy / path.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        want, described = [], []
        for path, unit, offset, raw, (name, _, break_), name_of_kind in plan:
            target = copy / path.relative_to(root)
            text = target.read_text()
            at = unit.start + offset
            if text[at:at + len(raw)] != raw:
                print(f"control: the quotation at {path.relative_to(root)} is not where the gate "
                      "says it is", file=out)
                return 2
            broken = break_(raw)
            target.write_text(text[:at] + broken + text[at + len(raw):])
            where = f"{path.relative_to(root).as_posix()}:{text.count(chr(10), 0, at) + 1}"
            want.append((where, normalize(readable(broken, unit.kind))))
            described.append(f"{name} in {name_of_kind} at {where}")
        run = io.StringIO()
        status, findings, _ = gate(copy, cache_dir, out=run)
    got = sorted((f.where, f.phrase) for f in findings)
    ok = status == 1 and len(want) == len(BREAKS) and got == sorted(want)
    short = "" if len(want) == len(BREAKS) else (
        f"; only {len(want)} of {len(BREAKS)} quotations fit to be broken, so the gate accepts too little")
    print(f"control {'noticed' if ok else 'NOT noticed'}: the gate reported {len(got)} of "
          f"{len(want)} quotations broken in a copy of the tree ({'; '.join(described)})"
          + ("" if ok else f", with exit {status}{short}"), file=out)
    if not ok:
        print(run.getvalue(), file=out, end="")
    return 0 if ok else 1


def main(argv):
    ap = argparse.ArgumentParser(prog="check_rfc_quotes.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", nargs="?", default="check", choices=["check", "selftest", "control"])
    ap.add_argument("--root", type=Path, default=REPO, help="the tree to read (default: this repository)")
    ap.add_argument("--cache", type=Path, default=CACHE_DIR, help="rfc_tool.py's cache directory")
    ap.add_argument("--min", type=int, default=1, help="fail with exit 2 if fewer quotations than this are checked")
    ap.add_argument("-v", "--verbose", action="store_true", help="also print every quotation that is in its RFC")
    a = ap.parse_args(argv)
    if a.command == "selftest":
        return selftest()
    if a.command == "control":
        return control(a.root, a.cache)
    return scan(a.root, a.cache, minimum=a.min, verbose=a.verbose)[0]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
