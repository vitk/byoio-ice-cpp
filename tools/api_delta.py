#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["libclang==18.1.1"]
# ///
"""api_delta.py -- what the public declarations of the headers gained, lost or
changed between two trees.

A release's notes say what it changed; this reads it out of the headers. Every
declaration in the public headers -- each namespace, class, function, function
and class template, concept, type alias, enum and enumerator, constant,
using-declaration and member, with its type and its access -- is read from each
tree through libclang, and the two lists are compared. A declaration that is
on one side only is new or gone; a name with its kind on both sides and
another type or access is changed.

Usage (run with `uv run tools/api_delta.py ...`, or plain `python3` where
libclang's Python binding is installed):
    api_delta.py v0.20.0                 # that revision against the working tree
    api_delta.py v0.19.2 v0.20.0         # two revisions
    api_delta.py --list v0.20.0          # every declaration of one tree

A revision's headers are read with `git show`; the working tree's are read
where they are. The report ends with the counts a release's notes quote: how
many declarations went, changed or arrived, by access.

What is compared: a declaration's qualified name, its kind, its type as it is
written (for a type alias, the canonical type it names -- the binding gives
no other; for an enum, its integer type; for a record, its keyword; for a
class template, a concept, a namespace alias or a using-declaration, nothing)
and its access: `none` at namespace scope, `anonymous` in an anonymous namespace,
`public`, `private` or `protected` for a member, and `in a private struct` or
`in a protected struct` for anything declared under a member class that is not a
consumer's to name, whatever its own keyword. A class template's
specialisation is told from the template by its arguments in the name.
`noexcept` is part of a function's type and is compared. The default
arguments are compared too: each parameter's, read from the text of the
parameter itself, and each template parameter's for a template -- a call that
omits one is written against that text. A default added, removed or changed
is a changed declaration, and the report prints the two texts.

Not compared: constexpr, static, explicit, virtual and attributes, the rest
of a template parameter list (its parameters' names and kinds), a
requires-clause, what each header includes, and every function body. A
namespace alias is compared by its name alone, not by what it points at, and
a concept by its name alone, not by its expression. Layout, size and the rest
of the ABI are not read. A variable template is read as `UnexposedDecl`: that
is the kind the binding has for it. A default written through an object-like
macro is read as the macro is spelled. Two writings are not read whole: a
default whose whole text is a function-like macro's expansion is read as
nothing after the `=`, and one whose `=` itself comes from a macro is not read
at all. No default of this tree is written either way.

It needs libclang's Python binding (the script block pins it: `uv run
tools/api_delta.py ...`), a clang++ to ask for its resource directory
(libclang does not find clang's own headers by itself), and whatever the
public headers include (OpenSSL's, with libssl-dev).

Exit 0: a report was printed. Exit 2: the run proved nothing -- no binding or
one whose library does not load, no clang++, a revision git does not know, no
header under a tree's include/ (or fewer than --min), or a header that does
not parse. It is a report, not a gate: a public declaration that went is
printed, and the exit status is 0.
"""
from __future__ import annotations

import argparse
import collections
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PIN = "libclang==18.1.1"
WORKTREE = "worktree"
# libclang's kind of a declaration that is the API, and what the report calls it.
KINDS = {
    "NAMESPACE": "NamespaceDecl", "NAMESPACE_ALIAS": "NamespaceAliasDecl", "TYPEDEF_DECL": "TypedefDecl",
    "TYPE_ALIAS_DECL": "TypeAliasDecl", "TYPE_ALIAS_TEMPLATE_DECL": "TypeAliasTemplateDecl",
    "ENUM_DECL": "EnumDecl", "ENUM_CONSTANT_DECL": "EnumConstantDecl",
    "CLASS_DECL": "CXXRecordDecl", "STRUCT_DECL": "CXXRecordDecl", "UNION_DECL": "CXXRecordDecl",
    "CLASS_TEMPLATE": "ClassTemplateDecl",
    "CLASS_TEMPLATE_PARTIAL_SPECIALIZATION": "ClassTemplatePartialSpecializationDecl",
    "FUNCTION_DECL": "FunctionDecl", "CXX_METHOD": "CXXMethodDecl", "CONSTRUCTOR": "CXXConstructorDecl",
    "DESTRUCTOR": "CXXDestructorDecl", "CONVERSION_FUNCTION": "CXXConversionDecl",
    "FUNCTION_TEMPLATE": "FunctionTemplateDecl",
    "FIELD_DECL": "FieldDecl", "VAR_DECL": "VarDecl", "USING_DECLARATION": "UsingDecl", "CONCEPT_DECL": "ConceptDecl",
}
TAG = {"CLASS_DECL": "class", "STRUCT_DECL": "struct", "UNION_DECL": "union"}
# What holds members: a member of a private one is not a consumer's to name.
RECORDS = frozenset(TAG) | {"CLASS_TEMPLATE", "CLASS_TEMPLATE_PARTIAL_SPECIALIZATION"}
# Not walked into: a function's body holds statements and local variables.
BODIES = frozenset({"FUNCTION_DECL", "CXX_METHOD", "CONSTRUCTOR", "DESTRUCTOR", "FUNCTION_TEMPLATE",
                    "CONVERSION_FUNCTION", "LAMBDA_EXPR"})
ALIASES = frozenset({"TYPEDEF_DECL", "TYPE_ALIAS_DECL", "TYPE_ALIAS_TEMPLATE_DECL"})
OWN = {"PUBLIC": "public", "PRIVATE": "private", "PROTECTED": "protected"}
SHIELDED = {"PRIVATE": "in a private struct", "PROTECTED": "in a protected struct"}
NAMED_WITH_TEMPLATE_ARGUMENTS = frozenset({"CONSTRUCTOR", "DESTRUCTOR", "FUNCTION_TEMPLATE"})
WIDEST_ACCESS = max(len(s) for s in (*OWN.values(), *SHIELDED.values(), "none", "anonymous"))

Declaration = collections.namedtuple("Declaration", "name kind type access defaults")

# Whose extent is read for a default argument: a function's parameters and those of a
# function template; a template's parameters for every other kind of template.
FUNCTIONS = frozenset({"FUNCTION_DECL", "CXX_METHOD", "CONSTRUCTOR", "DESTRUCTOR", "CONVERSION_FUNCTION"})
TEMPLATE_PARAMETERS = ("TEMPLATE_TYPE_PARAMETER", "TEMPLATE_NON_TYPE_PARAMETER", "TEMPLATE_TEMPLATE_PARAMETER")
DEFAULTS_READ = {kind: ("PARM_DECL",) for kind in FUNCTIONS}
DEFAULTS_READ.update({"FUNCTION_TEMPLATE": ("PARM_DECL", *TEMPLATE_PARAMETERS)})
DEFAULTS_READ.update({kind: TEMPLATE_PARAMETERS for kind in (
    "CLASS_TEMPLATE", "CLASS_TEMPLATE_PARTIAL_SPECIALIZATION", "TYPE_ALIAS_TEMPLATE_DECL")})
# A bracket and the one that closes it: an `=` between a pair is not a default's.
PAIRS = {"<": ">", "(": ")", "{": "}"}


class CannotRead(Exception):
    """The run can say nothing about a tree; main() turns it into exit 2."""


def binding():
    """libclang's Python module with its library loaded, or CannotRead saying how to get it."""
    try:
        from clang import cindex
    except ImportError:
        raise CannotRead(f"libclang's Python binding is not installed here. Run: uv run tools/api_delta.py ... "
                         f"(the script block names {PIN}), or install it: python3 -m pip install {PIN}") from None
    try:
        cindex.Index.create()
    except cindex.LibclangError as e:
        # The module loads its library at its first use, not at import, and
        # raises its own error there.
        raise CannotRead(f"libclang's Python binding is installed, but its library does not load: {e}") from None
    return cindex


def resource_dir(cxx="clang++"):
    """Where clang++ keeps the headers of its own: libclang does not find them unaided."""
    try:
        run = subprocess.run([cxx, "-print-resource-dir"], capture_output=True, text=True)
    except OSError as e:
        raise CannotRead(f"{cxx} did not run ({e}); pass --resource-dir DIR") from None
    if run.returncode != 0 or not run.stdout.strip():
        raise CannotRead(f"`{cxx} -print-resource-dir` answered {run.returncode}: {run.stderr.strip()[:200]}; "
                         "pass --resource-dir DIR")
    return run.stdout.strip()


def parents(cursor):
    """The semantic parents of a declaration, innermost first, up to the translation unit."""
    parent = cursor.semantic_parent
    while parent is not None and parent.kind.name != "TRANSLATION_UNIT":
        yield parent
        parent = parent.semantic_parent


def own_name(cursor):
    """A declaration's own name: a specialisation's with its template arguments, a constructor's without."""
    kind, spelling = cursor.kind.name, cursor.spelling
    if kind == "NAMESPACE":
        return spelling or "(anonymous)"
    if kind == "CLASS_TEMPLATE_PARTIAL_SPECIALIZATION" or (kind in TAG and "<" in cursor.displayname):
        return cursor.displayname
    if kind in NAMED_WITH_TEMPLATE_ARGUMENTS and not spelling.startswith("<") and "<" in spelling:
        # a constructor of a class template, and a constructor template: the class is named by its parents
        return spelling.split("<", 1)[0]
    return spelling


def qualified(cursor):
    """The declaration's name after those of its parents, outermost first."""
    return "::".join([own_name(p) for p in reversed(list(parents(cursor)))] + [own_name(cursor)])


def access_label(cursor):
    """How a consumer reaches a declaration: see the module docstring."""
    chain = list(parents(cursor))
    records = [p for p in chain if p.kind.name in RECORDS]
    if not records:
        namespaces = [p for p in chain if p.kind.name == "NAMESPACE"]
        if cursor.kind.name == "NAMESPACE":
            namespaces.append(cursor)
        return "anonymous" if any(not p.spelling for p in namespaces) else "none"
    for record in records:
        if record.access_specifier.name in SHIELDED:
            return SHIELDED[record.access_specifier.name]
    if cursor.access_specifier.name not in OWN:
        raise CannotRead(f"{qualified(cursor)} is in a record and has the access "
                         f"{cursor.access_specifier.name}, which is none of public, private and protected")
    return OWN[cursor.access_specifier.name]


def declaration_type(cursor):
    """What the report compares a declaration's type by: see the module docstring."""
    kind = cursor.kind.name
    if kind in TAG:
        return TAG[kind]
    if kind in ("CLASS_TEMPLATE", "CLASS_TEMPLATE_PARTIAL_SPECIALIZATION", "USING_DECLARATION"):
        return ""
    if kind in ALIASES:
        target = cursor
        if kind == "TYPE_ALIAS_TEMPLATE_DECL":
            # the template's own declaration is the alias written under it
            target = next((c for c in cursor.get_children() if c.kind.name == "TYPE_ALIAS_DECL"), None)
        if target is None:
            raise CannotRead(f"{qualified(cursor)}: a type alias template with no alias under it")
        return target.type.get_canonical().spelling
    if kind == "ENUM_DECL":
        return cursor.enum_type.spelling
    return cursor.type.spelling


def assignment_at(text):
    """The offset of the `=` that begins a default argument in a parameter's text, or -1.
    One between a pair of brackets is not at depth zero: a default's own, or a function
    type's. `==`, `<=`, `>=` and `!=` are not assignments."""
    stack = []
    for i, ch in enumerate(text):
        if ch in PAIRS:
            stack.append(PAIRS[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
        elif ch == "=" and not stack and text[i + 1:i + 2] != "=" and text[i - 1:i] not in ("<", ">", "!", "="):
            return i
    return -1


def extent_text(cursor, sources):
    """A cursor's extent as text: the file's bytes from its start to its end, the end being one
    past the last character (a parameter is `[int b = 3)` when one is added)."""
    e = cursor.extent
    return sources[Path(str(e.start.file)).resolve()][e.start.offset:e.end.offset].decode()


def collapsed(text):
    """A default as one line: its runs of whitespace, comments included, as one space each."""
    return " ".join(text.split())


def defaults(cursor, sources):
    """The default arguments a declaration is written with, `name = text` each, or ''.

    `sources` holds each header's bytes: the offsets are into them, and into the bytes,
    not the characters (a comment's em dash before a parameter would move the text read).
    An unnamed parameter is read as `<unnamed>`.
    """
    found = []
    for p in cursor.get_children():
        if p.kind.name not in DEFAULTS_READ.get(cursor.kind.name, ()):
            continue
        text = extent_text(p, sources)
        at = assignment_at(text)
        if at >= 0:
            found.append(f"{p.spelling or '<unnamed>'} = {collapsed(text[at + 1:])}")
    return "; ".join(found)


def counted(cursor):
    """Is this cursor a declaration of the API? A variable template has no kind of its own here."""
    return cursor.spelling != "" if cursor.kind.name == "UNEXPOSED_DECL" else cursor.kind.name in KINDS


def walk(cursor):
    yield cursor
    if cursor.kind.name not in BODIES:
        for child in cursor.get_children():
            yield from walk(child)


def top_level(tu, prefix):
    """The translation unit's own declarations that are written under include/.

    Only those are walked into: a declaration sits where its outermost enclosing
    one does, and the standard library's several hundred thousand declarations
    are elsewhere.
    """
    return [top for top in tu.cursor.get_children()
            if top.location.file is not None and str(top.location.file).startswith(prefix)]


def identity(cursor, where):
    """What makes two cursors one declaration: its USR. A using-declaration's
    USR is its target's, so that one is told apart by its header and its scope."""
    if cursor.kind.name == "USING_DECLARATION":
        return ("using", where, qualified(cursor))
    return ("usr", cursor.get_usr())


def read_tree(include_dir, cindex, resource):
    """({Declaration: where}, number of headers): every declaration in the .hpp files under include_dir."""
    include_dir = include_dir.resolve()
    headers = sorted(include_dir.rglob("*.hpp"))
    if not headers:
        raise CannotRead(f"no header found under {include_dir}; nothing was read")
    sources = {h.resolve(): h.read_bytes() for h in headers}
    with tempfile.TemporaryDirectory() as d:
        source = Path(d) / "all.cpp"
        source.write_text("".join(f'#include "{h.relative_to(include_dir).as_posix()}"\n' for h in headers))
        tu = cindex.Index.create().parse(str(source), args=["-std=c++20", f"-I{include_dir}", "-resource-dir", resource])
        errors = [f"{Path(str(x.location.file)).name}:{x.location.line}: {x.spelling}"
                  for x in tu.diagnostics if x.severity >= cindex.Diagnostic.Error]
        if errors:
            raise CannotRead("the headers do not parse: " + "; ".join(errors[:3]))
        # One entry per declaration, however many times it is written: an
        # out-of-line definition and a namespace reopened repeat a USR. The
        # first writing is kept, and gives way only to a later one when it has
        # no access of its own and the later one does.
        prefix = f"{include_dir}/"
        kept = {}
        for top in top_level(tu, prefix):
            for cursor in walk(top):
                if not counted(cursor):
                    continue
                where = f"{str(cursor.location.file)[len(prefix):]}:{cursor.location.line}"
                key = identity(cursor, where)
                old = kept.get(key)
                if old is None or (old[0].access_specifier.name == "INVALID" and cursor.access_specifier.name != "INVALID"):
                    kept[key] = (cursor, where)
    declarations = {}
    for cursor, where in kept.values():
        name = qualified(cursor)
        if cursor.kind.name == "USING_DECLARATION":
            # keyed by the header as well: one can leave a header while another keeps it
            name = f"[{where.rsplit(':', 1)[0]}] {name}"
        key = Declaration(name, KINDS.get(cursor.kind.name, "UnexposedDecl"),
                          declaration_type(cursor), access_label(cursor), defaults(cursor, sources))
        declarations.setdefault(key, where)
    return declarations, len(headers)


def git_tree(rev, minimum, cindex, resource):
    """The declarations of the headers under include/ at a revision."""
    def git(*args):
        run = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True)
        if run.returncode != 0:
            raise CannotRead(f"git {args[0]} {rev}: {run.stderr.decode(errors='replace').strip()[:200]}")
        return run.stdout
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        include = root / "include"
        headers = [n for n in git("ls-tree", "-r", "--name-only", rev, "--", "include").decode().split("\n")
                   if n.endswith(".hpp")]
        for name in headers:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(git("show", f"{rev}:{name}"))
        declarations, count = read_tree(include, cindex, resource)
    if count < minimum:
        raise CannotRead(f"{rev}: {count} headers under include/, fewer than the {minimum} this run must see")
    return declarations, count


def working_tree(minimum, cindex, resource):
    """The declarations of the headers under include/ as they are on disk."""
    declarations, count = read_tree(REPO / "include", cindex, resource)
    if count < minimum:
        raise CannotRead(f"the working tree: {count} headers under include/, fewer than the {minimum} this run must see")
    return declarations, count


def tree(rev, minimum, cindex, resource):
    """(declarations, number of headers) of a revision, or of the working tree when rev is `worktree`."""
    if rev == WORKTREE:
        return working_tree(minimum, cindex, resource)
    return git_tree(rev, minimum, cindex, resource)


def delta(old, new):
    """(removed, added), each [(status, Declaration, where)]: what is on one side only.

    `gone` or `new` on one side only; `CHANGED` where a name with its kind is on both
    sides with another type or access.
    """
    def side(these, other, alone_word):
        alone = sorted(d for d in these if d not in other)
        moved = {(d.name, d.kind) for d in these if d not in other}
        moved &= {(d.name, d.kind) for d in other if d not in these}
        return [("CHANGED" if (d.name, d.kind) in moved else alone_word, d, these[d]) for d in alone]
    return side(old, new, "gone"), side(new, old, "new")


def line(d, where, label):
    """One declaration of the report: access, kind, name, type, where it is written, and its defaults."""
    return (f"[{d.access:{WIDEST_ACCESS}}] {d.kind} {d.name}{'' if not d.type else ' : ' + d.type}"
            f"   ({label} {where}){'' if not d.defaults else ' [' + d.defaults + ']'}")


def counts(entries):
    """How many of `entries` there are per access label, smallest label first."""
    by_access = collections.Counter(d.access for _, d, _ in entries)
    return ", ".join(f"{access} {n}" for access, n in sorted(by_access.items()))


def report(old_label, old, old_headers, new_label, new, new_headers, out=sys.stdout):
    """The report of two trees, in the order a release's notes quote it. Returns (removed, added)."""
    for label, these, n in ((old_label, old, old_headers), (new_label, new, new_headers)):
        print(f"{label}: {len(these)} declarations in {n} public headers", file=out)
    removed, added = delta(old, new)
    sections = ((f"NOT IN {new_label} any more", removed, old_label), (f"NOT IN {old_label} yet", added, new_label))
    for title, entries, label in sections:
        print(f"\n== {title} ({len(entries)})", file=out)
        for status, d, where in entries:
            print(f"  {status:7} {line(d, where, label)}", file=out)
    print("\n== in short", file=out)
    for title, entries, _ in sections:
        for status in ("gone", "CHANGED", "new"):
            these = [e for e in entries if e[0] == status]
            if these:
                print(f"  {title}: {status} {len(these)} ({counts(these)})", file=out)
    return removed, added


def main(argv):
    ap = argparse.ArgumentParser(prog="api_delta.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--list", action="store_true", help="print every declaration of one tree")
    ap.add_argument("--min", type=int, default=1, help="fewer headers under include/ than this is a problem of the run (exit 2)")
    ap.add_argument("--resource-dir", help="clang's resource directory (default: ask clang++)")
    ap.add_argument("old", help=f"a git revision, or {WORKTREE}")
    ap.add_argument("new", nargs="?", default=None, help=f"a git revision (default: {WORKTREE})")
    a = ap.parse_args(argv)
    try:
        if a.list and a.new is not None:
            raise CannotRead("--list reads one tree; two revisions were named")
        cindex = binding()
        resource = a.resource_dir or resource_dir()
        old, old_headers = tree(a.old, a.min, cindex, resource)
        if a.list:
            for d in sorted(old):
                print(f"  {line(d, old[d], a.old)}")
            return 0
        new_label = a.new or WORKTREE
        new, new_headers = tree(new_label, a.min, cindex, resource)
        report(a.old, old, old_headers, new_label, new, new_headers)
        return 0
    except CannotRead as e:
        print(f"api_delta.py: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
