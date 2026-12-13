#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["libclang==18.1.1"]
# ///
"""Tests for api_delta.py, the declaration delta.

The reader's rules were each taken from what libclang returns for a shape, and
each is held here by a row whose answer is known. One fixture tree of three
headers holds every shape: a record at namespace scope, a member of a private
and of a protected member record, a record two levels under a private one, an
enum nested in a class, a class template's partial and explicit
specialisations, an out-of-line definition, a using-declaration in two
headers, a namespace reopened, a constructor of a class template, a deduction
guide, a friend function declared in a class and one defined there, overloads,
an alias, a namespace alias, a function template, a concept, a variable
template, and a function that instantiates the templates it calls. The reading
of that tree is compared line for line with the list written below, and every
kind the reader counts has a row in it.

The defaults are read the same way, from a shape: a parameter's default read
from its own text, over a brace, a bracket and an `==`; a type written with an
`operator==` in it; a comment's em dash before a parameter; a defaulted
`operator==`, which is no default argument; a template parameter's default for
a class template, a function template, an alias template and a partial
specialisation; an unnamed template parameter whose default runs over two
lines. In a tree of their own are the two writings through a macro the reader
does not read whole, held as rows so that neither changes silently.

Then each rule is replaced by a wrong one in-process, and a named row is
required to move: the shield dropped, every access read as `none`, a member
of a class read as being at namespace scope, a record without its keyword,
enumerators not counted, a specialisation named like its template, a
constructor of a class template named with the class's template arguments, a
declaration with no parents, a name without its parents, an enum read by its
name instead of its integer type, an alias read as a type of its own name, a
using-declaration told only by its target, nothing walked, only the top of the
tree read, function bodies walked, every cursor counted, and, of the defaults,
none read, the template parameters' not read, no `=` ever found, the first `=`
taken whatever follows it, an extent read one character past its end, one read
in characters where the offsets are bytes, and a default left on the lines it
was written over. A row that no broken
rule can move proves nothing about the rule it sits next to.

The command is run as a program too, for each way it has of proving nothing
(no binding, a binding whose library does not load, a revision git does not
know, a resource directory that is not there, fewer headers than the
minimum): each must be exit 2 and say why.

The last test is the tool's acceptance: the delta of v0.19.2 against v0.20.0
as the 0.20.0 release recorded it, 72 declarations by status, access and
name, and the lines it ends with, among them the eighteen new public members
the tag's notes corrected the release's count to. The list below is the
release's own record, read by the scanner of that day, not by this tool. The
defaults are asserted beside those 72, from the two releases' headers: the
parameter `ServerNonces::issue()` gained, with its default, as the tag's
notes said by hand, and the two `finish_response()` gained.

Run: uv run tools/test_api_delta.py [-v]    (or python3, where libclang's binding is installed)
"""
from __future__ import annotations

import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import api_delta  # noqa: E402

TOOL = os.path.join(HERE, "api_delta.py")
# What a broken rule of the defaults is built on: under mock.patch.object the module's own name is replaced.
EXTENT_TEXT = api_delta.extent_text
# A line of the report: status, access, kind, the name, the type when there is one, where it is
# written, and the defaults when there are any.
LINE = re.compile(r"^  (gone|new|CHANGED) +\[([a-z ]+)\] (\w+) (.+?)(?: : (.*?))?   \((\S+) (.*)\)(?: \[(.*)\])?$")
# The access labels, longest first where one is a prefix of another.
LABELS = r"in a private struct|in a protected struct|public|private|protected|none|anonymous"
# A line of the release's record: status, access, name. An access label has spaces of its own.
TRIPLE = re.compile(rf"(gone|new|CHANGED) ({LABELS}) (.+)")
# The kind in a row of the fixture: `access kind name : type`.
ROW_KIND = re.compile(rf"^({LABELS}) (\w+) ")

A_HPP = r'''#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace shape {
using std::optional;
struct Plain { int a; private: int b; protected: int c; };
class Klass {
    int hidden;
public:
    Klass() = default;
    explicit Klass(double);
    ~Klass();
    operator bool() const;
    static int made();
    [[nodiscard]] int nd(int x = 3) const noexcept;
    int& ref() &;
protected:
    int guarded;
    struct Guarded { int z; };
private:
    struct Hidden { int x; };
};
class Deep {
private:
    struct In { struct Most { int x; }; using T = int; enum E { e1 }; };
public:
    int use();
};
union U { int i; float f; };
struct Enums { enum class Kind { A, B }; private: enum Secret { S1 }; };
enum class Top { A2, B2 };
enum class Small : std::uint8_t { One };
namespace { int in_anonymous(); }
int at_namespace_scope(int q = 1);
int outlined();
int outlined() { return 1; }
inline int defined_here() { struct Local { int m; }; Local l{1}; return l.m; }
template <class A, class B> struct Pair { A first; B pick() const; private: B hidden_; };
template <class B> struct Pair<int, B> { int first; B pick() const; B other() const; };
template <> struct Pair<char, char> { char first; private: char secret; };
template <class T> struct Box { T value; Box() = default; explicit Box(T v) : value(v) {} };
template <class T> Box(T) -> Box<T>;
struct Wired { int run(); private: int secret(); };
int Wired::run() { return 1; }
int Wired::secret() { return 2; }
struct Base { void inherited(); };
struct Derived : Base { using Base::inherited; };
struct WithFriends { friend bool friendfn(const WithFriends&); int member; };
using Bytes = std::vector<std::byte>;
using Str = std::string;
typedef std::uint32_t Word;
template <class T> using Vec = std::vector<T>;
inline constexpr int kConst = 4;
template <class T> inline constexpr T kVar = T{};
static_assert(sizeof(int) == 4);
struct Spaced { bool operator ==(const Spaced&) const; };
int overload(int);
double overload(double);
int with_defaults(int a = 1, int b = 2 + 3, bool c = (1 == 2));
void brace_defaults(std::vector<int> v = {1, 2}, void (*cb)(int, int) = nullptr);
int compare_in_type(decltype(&Spaced::operator==) p = nullptr);
// — a comment with an em dash, three bytes wide in UTF-8, before a default
int after_a_dash(int q = 1);
struct Defaulted {
    bool operator==(const Defaulted&) const = default;
    Defaulted& operator=(const Defaulted&) = default;
    Defaulted(Defaulted&&) = default;
    ~Defaulted() = default;
};
template <class T, class U,
          class = std::enable_if_t<std::is_constructible_v<T, U&&> &&
                                   !std::is_same_v<U, T>>>
void across_lines(U&& from = U{});
}
'''

B_HPP = '''#pragma once
#include "shape/a.hpp"
namespace shape { using std::optional; using std::string; using std::vector; }
namespace other { using std::string; }
int at_global_scope();
'''

C_HPP = '''#pragma once
#include <compare>
#include <type_traits>
#include <vector>
namespace shape {
namespace inner { void in_inner(); }
namespace alias_of_inner = inner;
template <class T> T pass_through(T v);
template <class T> concept Sized = requires(T t) { sizeof(T); };
inline int uses_a_template() { return pass_through(1); }
template <class T> struct Holder { static constexpr int count = 0; T value; template <class U> U cast() const; };
inline Holder<int> make_holder() { return Holder<int>{1}; }
struct Ordered { int x; friend constexpr auto operator<=>(const Ordered&, const Ordered&) = default;
                 friend int inside(const Ordered& o) { return o.x; } };
enum Unscoped { first = 1, second = 2 };
template <typename... Ts> void takes_all(Ts... ts);
template <class T = int, class U = std::vector<T>> struct WithDefaults { T get(T fallback = T{}) const; };
template <class A = short, int N = 3, template <class> class C = std::vector> A tfun(C<A> items = C<A>{});
template <class T = long> using Aliased = T;
template <int N = (3 >= 2)> struct Compared {};
template <typename... Ts> struct Pack;
}
'''

# A tree of defaults written through macros: what the reader reads of them, as it is, not as it should be.
MACRO_TREE = {"m/m.hpp": r'''#pragma once
#define ONE 1
#define GIVEN(x) x
#define TYPE_AND_NAME int named
#define DEFAULTED = 4
void m1(int a = ONE);
void m2(int a = GIVEN(2));
void m3(TYPE_AND_NAME = 3);
void m4(int b DEFAULTED);
'''}
MACRO_ROWS = [
    "none FunctionDecl m1 : void (int) [a = ONE]",
    # the extent ends where the expansion begins
    "none FunctionDecl m2 : void (int) [a = ]",
    "none FunctionDecl m3 : void (int) [named = 3]",
    # the `=` is the macro's: no default is seen
    "none FunctionDecl m4 : void (int)",
]

# The fixture tree: a.hpp holds the shapes, b.hpp a using-declaration of a.hpp's names in a second header,
# c.hpp those a template has (and the functions that instantiate them: nothing of an instantiation is read).
TREE = {"shape/a.hpp": A_HPP, "shape/b.hpp": B_HPP, "shape/c.hpp": C_HPP}

# Every declaration of the fixture tree, as `access kind name : type [defaults]`.
EXPECTED = """
anonymous FunctionDecl shape::(anonymous)::in_anonymous : int ()
anonymous NamespaceDecl shape::(anonymous)
in a private struct CXXRecordDecl shape::Deep::In::Most : struct
in a private struct EnumConstantDecl shape::Deep::In::E::e1 : shape::Deep::In::E
in a private struct EnumDecl shape::Deep::In::E : unsigned int
in a private struct FieldDecl shape::Deep::In::Most::x : int
in a private struct FieldDecl shape::Klass::Hidden::x : int
in a private struct TypeAliasDecl shape::Deep::In::T : int
in a protected struct FieldDecl shape::Klass::Guarded::z : int
none CXXRecordDecl shape::Base : struct
none CXXRecordDecl shape::Deep : class
none CXXRecordDecl shape::Defaulted : struct
none CXXRecordDecl shape::Derived : struct
none CXXRecordDecl shape::Enums : struct
none CXXRecordDecl shape::Klass : class
none CXXRecordDecl shape::Ordered : struct
none CXXRecordDecl shape::Pair<char, char> : struct
none CXXRecordDecl shape::Plain : struct
none CXXRecordDecl shape::Spaced : struct
none CXXRecordDecl shape::U : union
none CXXRecordDecl shape::Wired : struct
none CXXRecordDecl shape::WithFriends : struct
none ClassTemplateDecl shape::Box
none ClassTemplateDecl shape::Compared [N = (3 >= 2)]
none ClassTemplateDecl shape::Holder
none ClassTemplateDecl shape::Pack
none ClassTemplateDecl shape::Pair
none ClassTemplateDecl shape::WithDefaults [T = int; U = std::vector<T>]
none ClassTemplatePartialSpecializationDecl shape::Pair<int, B>
none ConceptDecl shape::Sized
none EnumConstantDecl shape::Small::One : shape::Small
none EnumConstantDecl shape::Top::A2 : shape::Top
none EnumConstantDecl shape::Top::B2 : shape::Top
none EnumConstantDecl shape::Unscoped::first : shape::Unscoped
none EnumConstantDecl shape::Unscoped::second : shape::Unscoped
none EnumDecl shape::Small : std::uint8_t
none EnumDecl shape::Top : int
none EnumDecl shape::Unscoped : unsigned int
none FunctionDecl at_global_scope : int ()
none FunctionDecl shape::after_a_dash : int (int) [q = 1]
none FunctionDecl shape::at_namespace_scope : int (int) [q = 1]
none FunctionDecl shape::brace_defaults : void (std::vector<int>, void (*)(int, int)) [v = {1, 2}; cb = nullptr]
none FunctionDecl shape::compare_in_type : int (decltype(&Spaced::operator==)) [p = nullptr]
none FunctionDecl shape::defined_here : int ()
none FunctionDecl shape::friendfn : bool (const WithFriends &)
none FunctionDecl shape::inner::in_inner : void ()
none FunctionDecl shape::inside : int (const Ordered &)
none FunctionDecl shape::make_holder : Holder<int> ()
none FunctionDecl shape::operator<=> : std::strong_ordering (const Ordered &, const Ordered &)
none FunctionDecl shape::outlined : int ()
none FunctionDecl shape::overload : double (double)
none FunctionDecl shape::overload : int (int)
none FunctionDecl shape::uses_a_template : int ()
none FunctionDecl shape::with_defaults : int (int, int, bool) [a = 1; b = 2 + 3; c = (1 == 2)]
none FunctionTemplateDecl shape::<deduction guide for Box> : auto (T) -> Box<T>
none FunctionTemplateDecl shape::across_lines : void (U &&) [<unnamed> = std::enable_if_t<std::is_constructible_v<T, U&&> && !std::is_same_v<U, T>>; from = U{}]
none FunctionTemplateDecl shape::pass_through : T (T)
none FunctionTemplateDecl shape::takes_all : void (Ts...)
none FunctionTemplateDecl shape::tfun : A (C<A>) [A = short; N = 3; C = std::vector; items = C<A>{}]
none NamespaceAliasDecl shape::alias_of_inner
none NamespaceDecl other
none NamespaceDecl shape
none NamespaceDecl shape::inner
none TypeAliasDecl shape::Bytes : std::vector<std::byte>
none TypeAliasDecl shape::Str : std::basic_string<char>
none TypeAliasTemplateDecl shape::Aliased : type-parameter-0-0 [T = long]
none TypeAliasTemplateDecl shape::Vec : vector<type-parameter-0-0, allocator<type-parameter-0-0>>
none TypedefDecl shape::Word : unsigned int
none UnexposedDecl shape::kVar
none UsingDecl [shape/a.hpp] shape::optional
none UsingDecl [shape/b.hpp] other::string
none UsingDecl [shape/b.hpp] shape::optional
none UsingDecl [shape/b.hpp] shape::string
none UsingDecl [shape/b.hpp] shape::vector
none VarDecl shape::kConst : const int
private CXXMethodDecl shape::Wired::secret : int ()
private CXXRecordDecl shape::Deep::In : struct
private CXXRecordDecl shape::Klass::Hidden : struct
private EnumConstantDecl shape::Enums::Secret::S1 : shape::Enums::Secret
private EnumDecl shape::Enums::Secret : unsigned int
private FieldDecl shape::Klass::hidden : int
private FieldDecl shape::Pair::hidden_ : B
private FieldDecl shape::Pair<char, char>::secret : char
private FieldDecl shape::Plain::b : int
protected CXXRecordDecl shape::Klass::Guarded : struct
protected FieldDecl shape::Klass::guarded : int
protected FieldDecl shape::Plain::c : int
public CXXConstructorDecl shape::Box::Box : void ()
public CXXConstructorDecl shape::Box::Box : void (T)
public CXXConstructorDecl shape::Defaulted::Defaulted : void (Defaulted &&)
public CXXConstructorDecl shape::Klass::Klass : void ()
public CXXConstructorDecl shape::Klass::Klass : void (double)
public CXXConversionDecl shape::Klass::operator bool : bool () const
public CXXDestructorDecl shape::Defaulted::~Defaulted : void ()
public CXXDestructorDecl shape::Klass::~Klass : void ()
public CXXMethodDecl shape::Base::inherited : void ()
public CXXMethodDecl shape::Deep::use : int ()
public CXXMethodDecl shape::Defaulted::operator= : Defaulted &(const Defaulted &)
public CXXMethodDecl shape::Defaulted::operator== : bool (const Defaulted &) const
public CXXMethodDecl shape::Klass::made : int ()
public CXXMethodDecl shape::Klass::nd : int (int) const noexcept [x = 3]
public CXXMethodDecl shape::Klass::ref : int &() &
public CXXMethodDecl shape::Pair::pick : B () const
public CXXMethodDecl shape::Pair<int, B>::other : B () const
public CXXMethodDecl shape::Pair<int, B>::pick : B () const
public CXXMethodDecl shape::Spaced::operator== : bool (const Spaced &) const
public CXXMethodDecl shape::Wired::run : int ()
public CXXMethodDecl shape::WithDefaults::get : T (T) const [fallback = T{}]
public EnumConstantDecl shape::Enums::Kind::A : shape::Enums::Kind
public EnumConstantDecl shape::Enums::Kind::B : shape::Enums::Kind
public EnumDecl shape::Enums::Kind : int
public FieldDecl shape::Box::value : T
public FieldDecl shape::Holder::value : T
public FieldDecl shape::Ordered::x : int
public FieldDecl shape::Pair::first : A
public FieldDecl shape::Pair<char, char>::first : char
public FieldDecl shape::Pair<int, B>::first : int
public FieldDecl shape::Plain::a : int
public FieldDecl shape::U::f : float
public FieldDecl shape::U::i : int
public FieldDecl shape::WithFriends::member : int
public FunctionTemplateDecl shape::Holder::cast : U () const
public UsingDecl [shape/a.hpp] shape::Derived::inherited
public VarDecl shape::Holder::count : const int
""".split("\n")

# (the rule, what replaces it, a row of the fixture, whether the row appears once the rule is broken)
BREAKS = [
    ("SHIELDED", {}, "in a private struct FieldDecl shape::Klass::Hidden::x : int", False),
    ("access_label", lambda cursor: "none", "private FieldDecl shape::Plain::b : int", False),
    ("RECORDS", frozenset(), "protected CXXRecordDecl shape::Klass::Guarded : struct", False),
    ("TAG", {}, "none CXXRecordDecl shape::Plain : struct", False),
    ("KINDS", {k: v for k, v in api_delta.KINDS.items() if k != "ENUM_CONSTANT_DECL"},
     "none EnumConstantDecl shape::Top::A2 : shape::Top", False),
    ("own_name", lambda cursor: cursor.spelling,
     "public CXXMethodDecl shape::Pair<int, B>::other : B () const", False),
    ("NAMED_WITH_TEMPLATE_ARGUMENTS", frozenset(), "public CXXConstructorDecl shape::Box::Box : void (T)", False),
    ("parents", lambda cursor: iter([]), "anonymous NamespaceDecl shape::(anonymous)", False),
    ("qualified", lambda cursor: cursor.spelling, "private FieldDecl shape::Plain::b : int", False),
    ("declaration_type", lambda cursor: cursor.type.spelling, "none EnumDecl shape::Small : std::uint8_t", False),
    ("ALIASES", frozenset(), "none TypeAliasDecl shape::Bytes : std::vector<std::byte>", False),
    ("identity", lambda cursor, where: ("usr", cursor.get_usr()),
     "none UsingDecl [shape/b.hpp] shape::optional", False),
    ("top_level", lambda tu, prefix: [], "none NamespaceDecl shape", False),
    ("walk", lambda cursor: iter([cursor]), "private FieldDecl shape::Plain::b : int", False),
    ("BODIES", frozenset(), "none CXXRecordDecl shape::defined_here::Local : struct", True),
    # every cursor counted: template parameters come in, and the first access specifier (they share one USR)
    ("counted", lambda cursor: True, "private UnexposedDecl shape::Plain::", True),
    # ---- the defaults
    # nothing read for any declaration
    ("DEFAULTS_READ", {}, "none FunctionDecl shape::at_namespace_scope : int (int) [q = 1]", False),
    # a function's parameters still read, a template's parameters no more
    ("DEFAULTS_READ", {k: ("PARM_DECL",) for k in api_delta.DEFAULTS_READ if k in api_delta.FUNCTIONS},
     "none ClassTemplateDecl shape::WithDefaults [T = int; U = std::vector<T>]", False),
    # a function template's parameters no more: its template parameters are still read
    ("DEFAULTS_READ", {**api_delta.DEFAULTS_READ, "FUNCTION_TEMPLATE": api_delta.TEMPLATE_PARAMETERS},
     "none FunctionTemplateDecl shape::tfun : A (C<A>) [A = short; N = 3; C = std::vector; items = C<A>{}]", False),
    ("assignment_at", lambda text: -1, "public CXXMethodDecl shape::Klass::nd : int (int) const noexcept [x = 3]", False),
    # the first `=` wherever it is: the one of an `operator==` written in a type
    ("assignment_at", lambda text: text.find("="), "none FunctionDecl shape::compare_in_type : int (decltype(&Spaced::operator==)) [p = nullptr]", False),
    # an extent read one character past its end: the `)` or the `,` after the parameter
    ("extent_text", lambda cursor, sources: EXTENT_TEXT(cursor, sources) + ")",
     "none FunctionDecl shape::brace_defaults : void (std::vector<int>, void (*)(int, int)) [v = {1, 2}; cb = nullptr]", False),
    # the text decoded first and the byte offsets used on it: an em dash is three of the one, one of the other
    ("extent_text", lambda cursor, sources: sources[pathlib.Path(str(cursor.extent.start.file)).resolve()].decode()[
        cursor.extent.start.offset:cursor.extent.end.offset],
     "none FunctionDecl shape::after_a_dash : int (int) [q = 1]", False),
    ("collapsed", lambda text: text.strip(),
     "none FunctionTemplateDecl shape::across_lines : void (U &&) [<unnamed> = std::enable_if_t<std::is_constructible_v<T, U&&> && !std::is_same_v<U, T>>; from = U{}]",
     False),
]

# The 0.20.0 release's record of v0.19.2 against v0.20.0: `status access name`, each section as it was printed.
RECORDED_GONE = """
CHANGED private byoio::turn::TurnClient::current_key
CHANGED private byoio::turn::TurnClient::reissue
CHANGED private byoio::turn::TurnServerAgent::finish_response
CHANGED private byoio::turn::TurnServerAgent::handle_allocate
gone private byoio::turn::TurnServerAgent::make_text
gone private byoio::turn::TurnServerAgent::req_integrity_is_sha256
CHANGED public byoio::stun::ServerNonces::issue
""".split("\n")
RECORDED_NEW = """
new in a private struct byoio::turn::TurnClient::BuiltRequest::names_password_algorithm
new in a private struct byoio::turn::TurnClient::Pending::names_password_algorithm
new in a private struct byoio::turn::TurnServerAgent::PendingAllocate::response_sha256
new none byoio::stun::ChallengeAlgorithms
new none byoio::stun::LongTermRequest
new none byoio::stun::add_challenge_attributes
new none byoio::stun::add_long_term_response_integrity
new none byoio::stun::add_password_algorithm_attributes
new none byoio::stun::algorithms_of
new none byoio::stun::authenticate_long_term_request
new none byoio::stun::detail::base64_3
new none byoio::stun::detail::nonce_announces_algorithms
new none byoio::stun::detail::stun_payload
new none byoio::stun::detail::unbase64_3
new none byoio::stun::erase_integrity
new none byoio::stun::has_stun_attr
new none byoio::stun::kMaxOfferedPasswordAlgorithms
new none byoio::stun::kNonceCookie
new none byoio::stun::kRefusalDroppedAlgorithms
new none byoio::stun::kRefusalUnsupportedAlgorithms
new none byoio::stun::kSecurityFeaturePasswordAlgorithms
new none byoio::stun::long_term_key_for
new none byoio::stun::long_term_key_of
new none byoio::stun::nonce_announces_password_algorithms
new none byoio::stun::nonce_cookie
new none byoio::stun::nonce_security_features
new none byoio::stun::offered_password_algorithms
new none byoio::stun::password_algorithm_of
new none byoio::stun::password_algorithm_supported
new none byoio::stun::password_algorithms_agree
new none byoio::stun::password_algorithms_of
new none byoio::stun::read_challenge_algorithms
new none byoio::stun::replace_password_algorithm_attributes
new none byoio::stun::request_names_password_algorithm
new none byoio::stun::request_password_algorithm
new private byoio::ice::IceAgent::check_consent_timers
new private byoio::stun::ServerNonces::features_of
new private byoio::stun::ServerNonces::parse
new private byoio::stun::ServerNonces::read_offered
new private byoio::stun::StunClientTransaction::fail_challenge
new private byoio::stun::StunServerAgent::offered_algorithms
CHANGED private byoio::turn::TurnClient::current_key
CHANGED private byoio::turn::TurnClient::reissue
CHANGED private byoio::turn::TurnServerAgent::finish_response
CHANGED private byoio::turn::TurnServerAgent::handle_allocate
new private byoio::turn::TurnServerAgent::offered_algorithms
new public byoio::ice::IceAgentConfig::accelerated_clock
new public byoio::stun::ChallengeAlgorithms::algorithm
new public byoio::stun::ChallengeAlgorithms::listed
new public byoio::stun::ChallengeAlgorithms::refusal
new public byoio::stun::ChallengeAlgorithms::refuse
new public byoio::stun::CredentialPolicy::long_term_password
new public byoio::stun::CredentialPolicy::password_algorithms
new public byoio::stun::LongTermRequest::error
new public byoio::stun::LongTermRequest::key
new public byoio::stun::LongTermRequest::reason
new public byoio::stun::LongTermRequest::response_sha256
new public byoio::stun::ResponseCheck::require_sha256
CHANGED public byoio::stun::ServerNonces::issue
new public byoio::stun::ServerNonces::issued_with
new public byoio::stun::ServerNonces::valid
new public byoio::stun::StunClientCmd::password_algorithm
new public byoio::stun::StunClientCmd::password_algorithms
new public byoio::turn::TurnClient::Credentials::password_algorithm
new public byoio::turn::TurnClient::Credentials::password_algorithms
""".split("\n")


def row(d):
    """A declaration as the rows below are written."""
    return f"{d.access} {d.kind} {d.name}{'' if not d.type else ' : ' + d.type}{'' if not d.defaults else ' [' + d.defaults + ']'}"


def sections(text):
    """The report's two sections as [(status, access, name, ...)], and how many lines of them did not parse."""
    out, current, unparsed = {"gone": [], "new": []}, None, 0
    for line in text.split("\n"):
        if line.startswith("== NOT IN v0.20.0 any more"):
            current = out["gone"]
        elif line.startswith("== NOT IN v0.19.2 yet"):
            current = out["new"]
        elif line.startswith("== "):
            current = None
        elif current is not None and line.strip():
            m = LINE.match(line)
            if m:
                current.append(tuple(g.strip() if i == 1 else g for i, g in enumerate(m.groups())))
            else:
                unparsed += 1
    return out, unparsed


class NeedsLibclang:
    """The binding and clang's resource directory, found once for each test class."""

    @classmethod
    def setUpClass(cls):
        cls.cindex = api_delta.binding()
        cls.resource = api_delta.resource_dir()

    def reading(self, files):
        """Sorted rows of a tree holding `files` ({path under include/: text})."""
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                path = os.path.join(d, "include", name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
            declarations, headers = api_delta.read_tree(pathlib.Path(d, "include"), self.cindex, self.resource)
        return sorted(row(d) for d in declarations), headers


class TheReader(NeedsLibclang, unittest.TestCase):

    def test_every_shape_reads_as_its_known_row(self):
        got, headers = self.reading(TREE)
        self.assertEqual(headers, 3)
        self.assertEqual(got, sorted(r for r in EXPECTED if r))

    def test_every_kind_the_reader_counts_has_a_row(self):
        # A kind the reader counts and no row holds is a shape nothing here has seen.
        got, _ = self.reading(TREE)
        parsed = [m for m in map(ROW_KIND.match, got) if m]
        self.assertEqual(len(parsed), len(got), "a row of the fixture whose kind did not parse")
        self.assertEqual({m.group(2) for m in parsed}, set(api_delta.KINDS.values()) | {"UnexposedDecl"})

    def test_only_headers_are_read(self):
        # README.md and notes.txt sit under include/ as well: prose is not a header, and is not parsed.
        with_prose, headers = self.reading({**TREE, "README.md": "The headers of this directory.\n", "notes.txt": "int x;\n"})
        self.assertEqual(headers, 3)
        self.assertEqual(with_prose, self.reading(TREE)[0])

    def test_defaults_written_through_a_macro_are_read_as_far_as_they_are(self):
        # The tool's docstring says what is not read whole; these rows are that, not what should be.
        got, headers = self.reading(MACRO_TREE)
        self.assertEqual(headers, 1)
        self.assertEqual(got, sorted(MACRO_ROWS))

    def test_a_header_that_does_not_parse_stops_the_reading(self):
        with self.assertRaises(api_delta.CannotRead) as caught:
            self.reading({"shape/broken.hpp": "struct Broken {\n"})
        self.assertIn("the headers do not parse", str(caught.exception))

    def test_no_header_is_not_a_reading(self):
        with self.assertRaises(api_delta.CannotRead) as caught:
            self.reading({"README.md": "prose only\n"})
        self.assertIn("no header found", str(caught.exception))

    def test_a_member_whose_access_is_none_of_the_three_is_refused(self):
        # No header makes this cursor: a rule for what must not be passed over in silence.
        def cursor(kind, spelling, access, parent):
            return type("Cursor", (), {"kind": type("Kind", (), {"name": kind})(), "spelling": spelling,
                                       "displayname": spelling, "access_specifier": type("Access", (), {"name": access})(),
                                       "semantic_parent": parent})()
        record = cursor("CLASS_DECL", "Klass", "PUBLIC", None)
        with self.assertRaises(api_delta.CannotRead) as caught:
            api_delta.access_label(cursor("FIELD_DECL", "x", "INVALID", record))
        self.assertIn("Klass::x is in a record and has the access INVALID, which is none of public, private and protected",
                      str(caught.exception))

    def test_every_tracked_header_of_the_working_tree_is_read(self):
        # How many headers there are is git's to say, not a number written here: the
        # next release may add one. What is on disk and not tracked yet is read as well.
        listing = subprocess.run(["git", "-C", str(api_delta.REPO), "ls-files", "include"],
                                 capture_output=True, text=True, check=True)
        tracked = sum(name.endswith(".hpp") for name in listing.stdout.split("\n"))
        self.assertGreater(tracked, 50)
        declarations, headers = api_delta.working_tree(50, self.cindex, self.resource)
        self.assertGreaterEqual(headers, tracked, "a header git tracks under include/ was not read")
        self.assertGreater(len(declarations), 1_000)
        self.assertTrue(all(d.name.startswith(("byoio", "[byoio/")) for d in declarations),
                        "a declaration outside namespace byoio, or from a header that is not public")
        # Three defaults of the real tree, as their headers spell them: a parameter's, a template's
        # and one on an abbreviated function template, which has no function of its own to read under.
        by_name = {}
        for d in declarations:
            by_name.setdefault(d.name, []).append(d)
        self.assertEqual([d.defaults for d in by_name["byoio::stun::ServerNonces::issue"]], ["offered = {}"])
        self.assertEqual([d.defaults for d in by_name["byoio::ice::IceAgent"]],
                         ["CP = byoio::crypto::OpenSSLCrypto"])
        self.assertEqual([d.defaults for d in by_name["byoio::stun::add_message_integrity_sha256"]], ["digest_len = 32"])

    def test_the_pins_agree(self):
        for path in (TOOL, os.path.abspath(__file__)):
            with open(path, encoding="utf-8") as f:
                block = f.read().split("# /// script")[1].split("# ///")[0]
            self.assertIn(f'dependencies = ["{api_delta.PIN}"]', block, path)


class EveryRuleCanBeBroken(NeedsLibclang, unittest.TestCase):
    FIXTURE = TREE

    def test_a_broken_rule_moves_the_row_named_for_it(self):
        correct, _ = self.reading(self.FIXTURE)
        self.assertEqual(correct, sorted(r for r in EXPECTED if r), "the reading the rules are broken from")
        for rule, wrong, line, appears in BREAKS:
            with self.subTest(rule=rule):
                self.assertEqual(line in correct, not appears, "the row before the rule is broken")
                with mock.patch.object(api_delta, rule, wrong):
                    broken, _ = self.reading(self.FIXTURE)
                self.assertEqual(line in broken, appears, f"with {rule} broken, the row did not move")

    def test_the_delta_names_what_went_what_arrived_and_what_changed(self):
        old = {api_delta.Declaration("n::kept", "FunctionDecl", "int ()", "none", ""): "h:1",
               api_delta.Declaration("n::moved", "FunctionDecl", "int (int)", "none", ""): "h:2",
               api_delta.Declaration("n::gone", "FunctionDecl", "int ()", "public", ""): "h:3",
               api_delta.Declaration("n::defaulted", "FunctionDecl", "int (int)", "none", "x = 1"): "h:5"}
        new = {api_delta.Declaration("n::kept", "FunctionDecl", "int ()", "none", ""): "h:1",
               api_delta.Declaration("n::moved", "FunctionDecl", "int (int, int)", "none", ""): "h:2",
               api_delta.Declaration("n::fresh", "FunctionDecl", "int ()", "private", ""): "h:4",
               # the same type, another default: a call written against the old one may not compile
               api_delta.Declaration("n::defaulted", "FunctionDecl", "int (int)", "none", "x = 2"): "h:5"}
        removed, added = api_delta.delta(old, new)
        # each side in the order of the names
        self.assertEqual([(s, d.name) for s, d, _ in removed],
                         [("CHANGED", "n::defaulted"), ("gone", "n::gone"), ("CHANGED", "n::moved")])
        self.assertEqual([(s, d.name) for s, d, _ in added],
                         [("CHANGED", "n::defaulted"), ("new", "n::fresh"), ("CHANGED", "n::moved")])
        out = io.StringIO()
        api_delta.report("old", old, 1, "new", new, 1, out)
        text = out.getvalue()
        self.assertIn("  gone    [public               ] FunctionDecl n::gone : int ()   (old h:3)\n", text)
        self.assertIn("  CHANGED [none                 ] FunctionDecl n::moved : int (int, int)   (new h:2)\n", text)
        self.assertIn("  CHANGED [none                 ] FunctionDecl n::defaulted : int (int)   (old h:5) [x = 1]\n", text)
        self.assertIn("  CHANGED [none                 ] FunctionDecl n::defaulted : int (int)   (new h:5) [x = 2]\n", text)
        self.assertIn("  NOT IN new any more: CHANGED 2 (none 2)", text)
        self.assertIn("  NOT IN old yet: new 1 (private 1)", text)


class TheCommand(unittest.TestCase):

    def run_tool(self, *args, without_binding=False, pythonpath=None):
        # The binding may be on PYTHONPATH (a --target install): that is taken away only where it is the point.
        env = dict(os.environ)
        if without_binding:
            env.pop("PYTHONPATH", None)  # -S does not reach what PYTHONPATH names
        if pythonpath:
            env["PYTHONPATH"] = pythonpath + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run([sys.executable, *args], capture_output=True, text=True, env=env)

    def headers_at(self, rev):
        """How many .hpp files a revision has under include/, by git's own count."""
        listing = subprocess.run(["git", "-C", str(api_delta.REPO), "ls-tree", "-r", "--name-only", rev, "--", "include"],
                                 capture_output=True, text=True, check=True)
        return sum(name.endswith(".hpp") for name in listing.stdout.split("\n"))

    def test_no_binding_is_exit_2(self):
        r = self.run_tool("-S", TOOL, "v0.20.0", without_binding=True)
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("libclang's Python binding is not installed", r.stderr)

    def test_a_binding_whose_library_does_not_load_is_exit_2(self):
        # The binding that is installed, copied and pointed by its own configuration at a
        # library that is not there. It loads the library at its first use, not at import.
        package = pathlib.Path(api_delta.binding().__file__).parent
        with tempfile.TemporaryDirectory() as d:
            shadow = pathlib.Path(d, "clang")
            shutil.copytree(package, shadow, ignore=shutil.ignore_patterns("native", "__pycache__"))
            with open(shadow / "cindex.py", "a", encoding="utf-8") as f:
                f.write('\nConfig.library_file = "/nonexistent/libclang.so"\n')
            r = self.run_tool(TOOL, "--list", "v0.20.0", pythonpath=d)
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("installed, but its library does not load: /nonexistent/libclang.so", r.stderr)

    def test_a_revision_git_does_not_know_is_exit_2(self):
        r = self.run_tool(TOOL, "no-such-revision-000")
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("git ls-tree no-such-revision-000", r.stderr)

    def test_a_list_of_two_trees_is_exit_2(self):
        r = self.run_tool(TOOL, "--list", "v0.19.2", "v0.20.0")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--list reads one tree", r.stderr)

    def test_a_resource_directory_that_is_not_there_is_exit_2(self):
        r = self.run_tool(TOOL, "--resource-dir", "/nonexistent-resource-dir", "--list", "v0.20.0")
        if r.returncode == 0:
            # A libclang installed as a system library has clang's headers next to it and
            # finds them without the directory: then nothing reaches the parse, and this
            # control says so instead of pretending. CI fails on a skipped test.
            self.skipTest("this libclang parses without the resource directory: the control does not reach the parse")
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("the headers do not parse", r.stderr)

    def test_fewer_headers_than_the_minimum_is_exit_2(self):
        n = self.headers_at("v0.20.0")
        r = self.run_tool(TOOL, "--min", str(n + 1), "--list", "v0.20.0")
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn(f"v0.20.0: {n} headers under include/, fewer than the {n + 1}", r.stderr)

    def test_a_list_is_one_line_per_declaration_and_exit_0(self):
        r = self.run_tool(TOOL, "--list", "--min", "50", "v0.20.0")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertGreater(len(r.stdout.splitlines()), 1_000)


class TheAcceptance(NeedsLibclang, unittest.TestCase):

    def test_the_delta_the_0_20_0_release_recorded(self):
        for tag in ("v0.19.2", "v0.20.0"):
            known = subprocess.run(["git", "-C", api_delta.REPO, "rev-parse", "-q", "--verify", f"{tag}^{{commit}}"],
                                   capture_output=True)
            self.assertEqual(known.returncode, 0, f"{tag} is not in this clone; git fetch --tags")
        old, old_headers = api_delta.git_tree("v0.19.2", 50, self.cindex, self.resource)
        new, new_headers = api_delta.git_tree("v0.20.0", 50, self.cindex, self.resource)
        out = io.StringIO()
        api_delta.report("v0.19.2", old, old_headers, "v0.20.0", new, new_headers, out)
        got, unparsed = sections(out.getvalue())
        self.assertEqual(unparsed, 0)
        for side, recorded in (("gone", RECORDED_GONE), ("new", RECORDED_NEW)):
            lines = [r for r in recorded if r]
            triples = [m.groups() for m in map(TRIPLE.match, lines) if m]
            self.assertEqual(len(triples), len(lines), "a line of the record that did not parse")
            self.assertEqual(sorted((line[0], line[1], line[3]) for line in got[side]), sorted(triples))
        self.assertIn("NOT IN v0.20.0 any more: gone 2 (private 2)", out.getvalue())
        self.assertIn("NOT IN v0.20.0 any more: CHANGED 5 (private 4, public 1)", out.getvalue())
        self.assertIn("NOT IN v0.19.2 yet: CHANGED 5 (private 4, public 1)", out.getvalue())
        self.assertIn("NOT IN v0.19.2 yet: new 60 (in a private struct 3, none 32, private 7, public 18)", out.getvalue())

    def test_the_delta_states_the_defaults_the_release_gained(self):
        # What the tag's notes said by hand of ServerNonces::issue(): a parameter gained, with a
        # default, so a call written against three parameters still compiles. Read here from the
        # headers of the two revisions: nonce.hpp line 87 at v0.19.2, lines 97 and 98 at v0.20.0.
        # The three are the only lines of the record that carry a default: the other 69 changed
        # no parameter's.
        old, _ = api_delta.git_tree("v0.19.2", 50, self.cindex, self.resource)
        new, _ = api_delta.git_tree("v0.20.0", 50, self.cindex, self.resource)
        out = io.StringIO()
        api_delta.report("v0.19.2", old, 58, "v0.20.0", new, 58, out)
        got, unparsed = sections(out.getvalue())
        self.assertEqual(unparsed, 0)
        with_defaults = [(line[0], line[3], line[7]) for line in got["gone"] + got["new"] if line[7] is not None]
        self.assertEqual(with_defaults, [
            ("CHANGED", "byoio::turn::TurnServerAgent::finish_response",
             "request_key = std::nullopt; had_fingerprint = false"),
            ("CHANGED", "byoio::stun::ServerNonces::issue", "offered = {}"),
            ("CHANGED", "byoio::turn::TurnServerAgent::finish_response",
             "request_key = std::nullopt; had_fingerprint = false; request_algorithm = byoio::stun::kPwdAlgMd5; "
             "response_sha256 = false"),
        ])
        issue = [line for line in got["gone"] + got["new"] if line[3] == "byoio::stun::ServerNonces::issue"]
        self.assertEqual([(line[0], line[4], line[7]) for line in issue], [
            ("CHANGED", "std::string (const core::TransportAddress &, TimePoint, const CP &) const", None),
            ("CHANGED", "std::string (const core::TransportAddress &, TimePoint, const CP &, "
                        "const std::vector<std::uint16_t> &) const", "offered = {}"),
        ])
        finish = [line for line in got["gone"] + got["new"] if line[3] == "byoio::turn::TurnServerAgent::finish_response"]
        self.assertEqual([line[4].count(", ") for line in finish], [8, 10])


if __name__ == "__main__":
    unittest.main()
