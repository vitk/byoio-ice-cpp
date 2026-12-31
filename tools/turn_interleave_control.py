#!/usr/bin/env python3
"""turn_interleave_control.py -- the interleaving test must FAIL on a broken client.

tests/turn_client_interleave_tests.cpp holds every sequence of answers, ticks
and a failed connection on a TurnClient with a Refresh, a CreatePermission, a
ChannelBind and a Delete in flight against fifteen invariants, and passes
while the client keeps them. A pass says something only if the test can tell
a client that breaks one from the real one. So here the client is broken one
way per invariant -- a copy of its headers with one change in one of them,
compiled ahead of the tree's own -- and the test, built against that copy,
must fail by its report, naming the invariant the change breaks.

    python3 tools/turn_interleave_control.py control    # the tree's headers, twenty-six changes
    python3 tools/turn_interleave_control.py selftest  # the control, on outcomes it writes itself

`control` options: --cxx CXX (default: $CXX, else c++; GCC or Clang), -j N.

Exit 0: the test passed on the tree's own headers and failed, by invariant,
on every change. Exit 1: at least one change was not told from the real
tree -- the test passed on it, or failed without naming its invariant. Exit
2: the run proved nothing -- a change whose text is not in its header
exactly once (the header moved under the control: the control needs
rewriting, and this is not a pass), a build the compiler never ran or
refused, a copy the compiler did not open (read from its dependency file: a
test built on the real headers is no evidence), a test that did not pass on
the tree itself, or a report the control could not read. A summary line
ends a complete run.

The test is built optimized, with NDEBUG: its fourth depth, which takes
seventeen seconds on a client that keeps the invariants, and less on one that
breaks them, a run being cut at its first violation.

The selftest builds the tree and the first change once, at the test's first
depth (it proves the control, not the test, and the first change is told
there in a tenth of a second), and gives the control outcomes it must
refuse, each over what they really said -- a gate
that passes on the change, one that fails by a floor while its report names
the invariant, one that crashes or does not end, a dependency file that
names the tree's header and not the copy, a build the compiler never ran or
refused (the change's, the tree's own), a tree whose own test fails -- and
others it writes whole: a change looked for under another invariant, a gate
that explored nothing (a copy of the test with its subsets cut to none), a
change whose text is not in its header, a compiler that is not there. A refused run must stop at its
diagnosis: the selftest looks at what is said last, since a run refused
further on, by another check, has the exit status without the reason. And
one outcome it must accept: the tree and the first change as they are.

GCC and Clang only (the flags are theirs).
"""
import argparse
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_CXX = os.environ.get("CXX", "c++")
TEST = Path("tests/turn_client_interleave_tests.cpp")
CRYPTO = Path("src/openssl_crypto.cpp")
CLIENT = Path("include/byoio/turn/client.hpp")
RESPONSES = Path("include/byoio/turn/detail/client_responses.hpp")
TIMERS = Path("include/byoio/turn/detail/client_timers.hpp")
REQUESTS = Path("include/byoio/turn/detail/client_requests.hpp")
# The four headers a change is made in; all four are copied into every
# overlay, so that the client the test opens is the copy's whole.
HEADERS = [CLIENT, RESPONSES, TIMERS, REQUESTS]
FLAGS = ["-std=c++20", "-O2", "-DNDEBUG", "-Wall", "-Wextra"]
DID_NOT_RUN = 126  # the exit status of a build the compiler never saw
GATE_TIMEOUT = 600  # seconds the test is given; it takes seventeen
# The assertion that holds the invariants: as the test writes it, and as
# doctest prints it when it fails.
THE_CHECK = "CHECK(violating == 0);"
SELFTEST_DEPTH = 1  # the depth the selftest builds the test at
THE_FAILURE = "CHECK( violating == 0 )"

# What the client is broken by: a name, the header, the text changed, what it
# becomes, and the invariant the test must name (they are listed at the top of
# the test). One per invariant at the least, and the first of them twice: the
# rule itself, and the 300 that named no request before d4b72ce. L three
# times and N twice too: a refresh by timer not sent, one not said, and one
# refused with no retry armed; a challenge naming a large realm re-issued
# under the old one, and a request that does not fit under it re-issued all
# the same. And B once more beside its own: a CreatePermission's success that
# ends the allocation, which nothing but the clause on what a response may
# end tells from the real client. O three times: peer data delivered with no
# permission standing, a ChannelData delivered once its permission is gone and
# its binding still stands, and peer data delivered on an allocation the
# server has said is over, which only the latch on the maps tells from a live
# one. P four times: an ICMP said as data from the peer, an indication with
# neither attribute said as data, an ICMP said with no permission standing,
# and the data beside an ICMP delivered with it.
ERROR = "TurnClientEvent::Kind::Error"
END = ("        emit(TurnClientEvent{\n"
       "            TurnClientEvent::Kind::AllocationClosed, {}, {}, 0, {}, 0, {}, Error{}});\n")
CHANGES = [
    ("the_kind_always_an_Error", CLIENT,
     "        return method == kMethodCreatePermission ? TurnClientEvent::Kind::PermissionError\n"
     f"                                                 : {ERROR};\n",
     f"        return {ERROR};  // the change\n", "E"),
    ("a_300_naming_no_request", RESPONSES,
     "                         peer,\n"
     "                         channel,\n"
     "                         {},\n"
     '                         Error{ErrorCategory::Transaction, 300, "Try Alternate"}});\n',
     "                         TransportAddress{},  // the change\n"
     "                         0,\n"
     "                         {},\n"
     '                         Error{ErrorCategory::Transaction, 300, "Try Alternate"}});\n', "E"),
    ("a_permission_installed_after_the_allocation_is_gone", RESPONSES,
     "    // (failure_kind()), with its peer.\n"
     "    if (allocation_gone_ != GoneBy::None) {\n",
     "    // (failure_kind()), with its peer.\n"
     "    if (false) {  // the change\n", "F"),
    ("a_tick_ends_a_latched_allocation", TIMERS,
     "    if (alloc_expiry_at_ && allocation_gone_ == GoneBy::None && now >= *alloc_expiry_at_) {\n",
     "    if (alloc_expiry_at_ && now >= *alloc_expiry_at_) {  // the change\n", "B"),
    ("the_end_said_twice", TIMERS, END, END + END, "A"),
    ("a_failed_delete_back_to_an_allocation_said_over", TIMERS,
     "        if (allocation_gone_ != GoneBy::None) return true;\n",
     "        if (false) return true;  // the change\n", "I"),
    ("a_give_up_said_for_a_request_that_did_not_give_up", TIMERS,
     "        if (it->second.retx.given_up()) {\n",
     "        if (true) {  // the change\n", "H"),
    ("a_437_leaves_the_allocation_open", RESPONSES,
     "            state_ = State::Closed;\n"
     "            cancel_all();\n"
     "            emit(std::move(failure));\n",
     "            emit(std::move(failure));  // the change\n", "J"),
    ("nothing_to_wait_for_is_not_reported", CLIENT,
     "        return best;\n"
     "    }\n"
     "\n"
     "    result<void, Error> close() {\n",
     "        return std::nullopt;  // the change\n"
     "    }\n"
     "\n"
     "    result<void, Error> close() {\n", "D"),
    ("a_send_taken_while_the_delete_is_in_flight", REQUESTS,
     "    if (state_ != State::Allocated) {\n"
     '        return Error{ErrorCategory::Invalid, 0, "Send while not allocated"};\n'
     "    }\n"
     "    TurnMessage m;\n"
     "    m.method = kMethodSend;\n",
     "    if (state_ == State::Closed) {  // the change\n"
     '        return Error{ErrorCategory::Invalid, 0, "Send while not allocated"};\n'
     "    }\n"
     "    TurnMessage m;\n"
     "    m.method = kMethodSend;\n", "G"),
    ("a_permissions_failure_by_a_connection_said_by_an_Error", CLIENT,
     "                ev.kind = failure_kind(p.method);\n",
     f"                ev.kind = {ERROR};  // the change\n", "K"),
    ("a_refresh_that_cannot_be_signed_is_not_said", TIMERS,
     "    emit(TurnClientEvent{failure_kind(method), {}, {}, 0, peer, channel, {}, std::move(error)});\n"
     "}\n",
     "    (void)error;  // the change\n"
     "}\n", "L"),
    ("a_permissions_refresh_never_fires", TIMERS,
     "        if (p.refresh_at && now >= p.refresh_at) {\n",
     "        if (false && p.refresh_at && now >= p.refresh_at) {  // the change\n", "L"),
    ("a_refused_refresh_is_not_retried", TIMERS,
     "            pit->second.refresh_at = maintenance_retry_at(now, *pit->second.expiry_at);\n"
     "        }\n"
     "    } else if (method == kMethodChannelBind) {\n",
     "        }\n"
     "    } else if (method == kMethodChannelBind) {  // the change: no retry armed\n", "L"),
    ("the_deadline_never_ends_the_allocation", TIMERS,
     "    if (alloc_expiry_at_ && allocation_gone_ == GoneBy::None && now >= *alloc_expiry_at_) {\n",
     "    if (false) {  // the change\n", "B"),
    ("a_permissions_success_ends_the_allocation", RESPONSES,
     "    emit(TurnClientEvent{TurnClientEvent::Kind::PermissionOk, {}, {}, 0, p.peer, 0, {}, Error{}});\n"
     "    return {};\n"
     "}\n",
     "    emit(TurnClientEvent{TurnClientEvent::Kind::PermissionOk, {}, {}, 0, p.peer, 0, {}, Error{}});\n"
     "    state_ = State::Closed;  // the change\n"
     "    cancel_all();\n"
     "    emit(TurnClientEvent{TurnClientEvent::Kind::AllocationClosed, {}, {}, 0, {}, 0, {}, Error{}});\n"
     "    return {};\n"
     "}\n", "B"),
    ("an_answer_failing_integrity_is_discarded_on_a_reliable_transport_too", RESPONSES,
     "        if (reliable_) {\n",
     "        if (false) {  // the change\n", "M"),
    ("a_challenge_naming_a_large_realm_reissued_under_the_old_one", RESPONSES,
     "    next.realm = std::move(realm);\n",
     "    next.realm = creds_.realm;  // the change\n", "N"),
    ("a_request_that_does_not_fit_reissued_under_the_credentials_it_had", RESPONSES,
     "    auto built = build_request(m, next);\n"
     "    if (!built) {\n"
     "        fail_reissue(p, built.error());\n"
     "        return {};\n"
     "    }\n",
     "    auto built = build_request(m, next);\n"
     "    if (!built) built = build_request(m, creds_);  // the change\n"
     "    if (!built) {\n"
     "        fail_reissue(p, built.error());\n"
     "        return {};\n"
     "    }\n", "N"),
    ("data_without_a_permission", RESPONSES,
     "    if (!permission_live_for(peer)) return {};\n",
     "    // the change\n", "O"),
    ("channel_data_without_a_permission", RESPONSES,
     "    if (!permission_live_for(it->second.peer)) return {};\n",
     "    // the change\n", "O"),
    ("data_on_an_allocation_said_over", RESPONSES,
     "    if (allocation_gone_ != GoneBy::None) return false;\n",
     "    // the change\n", "O"),
    ("an_icmp_said_as_data", RESPONSES,
     "        ev.kind = TurnClientEvent::Kind::PeerIcmp;\n",
     "        ev.kind = TurnClientEvent::Kind::DataFromPeer;  // the change\n", "P"),
    ("an_indication_with_neither_said_as_data", RESPONSES,
     "    if (!has_data) return {};\n",
     "    // the change\n", "P"),
    ("an_icmp_said_with_no_permission_standing", RESPONSES,
     "    if (!permission_live_for(peer)) return {};\n",
     "    if (!has_icmp && !permission_live_for(peer)) return {};  // the change\n", "P"),
    ("the_data_beside_an_icmp_delivered_with_it", RESPONSES,
     "        ev.icmp = icmp;\n"
     "        emit(std::move(ev));\n"
     "        return {};\n"
     "    }\n",
     "        ev.icmp = icmp;\n"
     "        emit(std::move(ev));  // the change: no return, the data goes on\n"
     "    }\n", "P"),
]


def run(cmd, timeout=900, cwd=None):
    """(exit status, output) of a command; 126 and the reason if it never ran."""
    try:
        r = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, cwd=cwd)
    except OSError as e:
        return DID_NOT_RUN, f"the compiler did not run: {e}"
    except subprocess.TimeoutExpired:
        return DID_NOT_RUN, "it did not end"
    return r.returncode, (r.stdout + r.stderr).strip()


def first_errors(output, limit=3):
    """The compiler's error lines, up to `limit`, as the reader needs them."""
    lines = [l.strip() for l in output.split("\n") if "error" in l]
    return lines[:limit] if lines else [output.split("\n")[0][:200]]


def opened(dep_text, path):
    """Does a compiler's dependency file name `path`? A file the compiler did
    not open is a change that is not in the test it built."""
    return str(path) in dep_text.replace("\\\n", " ")


def read_report(text):
    """(runs, violating, {invariant: runs}) from what the test printed, or
    None if it printed no report."""
    head = re.search(r"^depth (\d+): (\d+) subsets, (\d+) runs, (\d+) violating an invariant$", text, re.M)
    if not head:
        return None
    by = {invariant: int(n) for invariant, n in re.findall(r"^  ([A-Z]): (\d+) run\(s\)", text, re.M)}
    return int(head.group(3)), int(head.group(4)), by


def build(work, label, cxx, overlay, source, gate_flags):
    """Compile the test against `overlay` (None: the tree alone) and link it.
    (exit status, output, binary, the text of the dependency file)."""
    obj, dep, binary = work / f"{label}.o", work / f"{label}.d", work / f"{label}"
    includes = [] if overlay is None else [f"-I{overlay}"]
    includes += [f"-I{REPO / 'include'}", f"-I{REPO / 'tests'}", f"-I{REPO / 'third_party/doctest'}"]
    status, output = run(shlex.split(cxx) + FLAGS + list(gate_flags) + includes
                         + ["-MMD", "-MF", str(dep), "-c", str(source), "-o", str(obj)], cwd=REPO)
    if status != 0:
        return status, output, binary, ""
    status, output = run(shlex.split(cxx) + [str(obj), str(work / "crypto.o"), "-lcrypto", "-o", str(binary)], cwd=REPO)
    return status, output, binary, (dep.read_text() if dep.is_file() else "")


def control(cxx=DEFAULT_CXX, source=None, changes=None, gate_flags=(), jobs=None, out=sys.stdout,
           build_test=None, outcome_of=None):
    """The test on the tree's headers, then on a copy with each change in it.
    Exit status as in the module docstring. `build_test` and `outcome_of` are
    the selftest's: the first stands in for a build, the second is put over
    what the test said once it ran."""
    source = REPO / TEST if source is None else Path(source)
    changes = CHANGES if changes is None else changes
    jobs = min(4, os.cpu_count() or 1) if jobs is None else jobs
    build_test = build if build_test is None else build_test
    # Each change's text is where it says, exactly once. A header that moved
    # under the control is the control's to rewrite, and is not a pass.
    for name, header, old, _new, _invariant in changes:
        n = (REPO / header).read_text().count(old)
        if n != 1:
            print(f"turn_interleave_control.py: {name}: its text is in {header} {n} times, not once; "
                  "the control needs rewriting", file=out)
            return 2
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        status, output = run(shlex.split(cxx) + FLAGS + [f"-I{REPO / 'include'}", "-c", str(REPO / CRYPTO),
                                                         "-o", str(work / "crypto.o")], cwd=REPO)
        if status != 0:
            print("turn_interleave_control.py: the crypto backend did not compile: " + output.split("\n")[0][:200],
                  file=out)
            return 2
        overlays = {"the tree": None}
        for name, header, old, new, _invariant in changes:
            overlay = work / f"overlay-{name}"
            for h in HEADERS:
                target = overlay / h
                target.parent.mkdir(parents=True, exist_ok=True)
                text = (REPO / h).read_text()
                target.write_text(text.replace(old, new) if h == header else text)
            overlays[name] = overlay / "include"
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
            built = dict(pool.map(lambda item: (item[0], build_test(work, item[0], cxx, item[1], source, gate_flags)),
                                  list(overlays.items())))

        def gate(label):
            status, output, binary, dep = built[label]
            if status == DID_NOT_RUN:
                print(f"turn_interleave_control.py: the build did not run for {label}: {output}", file=out)
                return None
            if status != 0:
                print(f"turn_interleave_control.py: the test did not build against {label}:", file=out)
                for line in first_errors(output):
                    print(f"      {line}", file=out)
                return None
            status, output = run([str(binary)], timeout=GATE_TIMEOUT, cwd=REPO)
            if outcome_of is not None:
                status, output, dep = outcome_of(label, status, output, dep)
            return status, output, dep

        the_tree = gate("the tree")
        if the_tree is None:
            return 2
        status, output, _dep = the_tree
        report = read_report(output)
        if status == DID_NOT_RUN:
            print(f"turn_interleave_control.py: the test built on the tree {output}", file=out)
            return 2
        if status != 0 or report is None or report[1] != 0:
            why = ("it did not pass" if status != 0 else "its report could not be read" if report is None
                   else f"{report[1]} runs violate an invariant")
            print(f"turn_interleave_control.py: the test did not pass on the tree itself ({why}): a test that "
                  "fails on the real client says nothing about a broken one", file=out)
            for line in output.split("\n"):
                if "ERROR:" in line or "test cases:" in line:
                    print(f"      {line.strip()[:200]}", file=out)
            return 2
        runs = report[0]
        print(f"ok    the tree: the test passed, {runs} runs", file=out)
        detected = 0
        for name, header, _old, _new, invariant in changes:
            result = gate(name)
            if result is None:
                return 2
            status, output, dep = result
            copy = work / f"overlay-{name}" / header
            if not opened(dep, copy):
                where = "of the tree, not of the copy" if opened(dep, REPO / header) else "nowhere"
                print(f"FAIL  {name}: the compiler opened {header} {where}; the test built is no evidence", file=out)
                return 2
            report = read_report(output)
            if status == 0:
                print(f"FAIL  {name}: the test PASSED on it; invariant {invariant} is not held by the test", file=out)
                continue
            if report is None:
                print(f"FAIL  {name}: the test failed without a report (exit {status}): a crash or a hang is not "
                      "detection", file=out)
                continue
            named = report[2].get(invariant, 0)
            by = ", ".join(f"{k} {v}" for k, v in sorted(report[2].items()) if v) or "none"
            if named == 0:
                print(f"FAIL  {name}: the test failed without naming {invariant} (named: {by})", file=out)
                continue
            if THE_FAILURE not in output:
                print(f"FAIL  {name}: the report names {invariant} ({named} run(s)), but the test did not fail by "
                      "the check that holds the invariants: by a floor, which proves the report and not the check",
                      file=out)
                continue
            detected += 1
            print(f"ok    {name}: invariant {invariant}, {named} run(s) of {report[0]}", file=out)
    if detected == len(changes):
        print(f"control noticed: {detected} of {len(changes)} changes detected, each by the invariant it breaks; "
              f"the test passed on the tree ({runs} runs)", file=out)
        return 0
    print(f"control NOT noticed: {detected} of {len(changes)} changes detected", file=out)
    return 1


def selftest(cxx=DEFAULT_CXX, out=sys.stdout):
    """Outcomes the control must refuse, and one it must accept. Exit 0 if all agree."""
    cases = []
    kind = CHANGES[0]
    name = kind[0]
    # The tree and the change are built once, at the first depth, and what they
    # said is kept for the outcomes put over it.
    cache = Path(tempfile.mkdtemp(prefix="turn-interleave-selftest-"))
    built = {}
    lock = threading.Lock()  # the control builds in parallel: a label is given once, under the lock

    def once(work, label, cxx_, overlay, source, gate_flags):
        """build(), the tree and the change once however many times the control asks."""
        with lock:
            if not (cache / "crypto.o").exists():
                shutil.copy(work / "crypto.o", cache / "crypto.o")
            key = (label, tuple(gate_flags))
            if key not in built:
                built[key] = build(cache, f"b{len(built)}", cxx_, overlay, source, gate_flags) + (overlay,)
        status, output, binary, dep, old = built[key]
        if old is not None and overlay is not None and old != overlay:
            # The dependency file names the copy of the build's own run.
            dep = dep.replace(str(old), str(overlay))
        return status, output, binary, dep

    def verdict(title, want_status, status, text, must, must_not, stops):
        """One scenario's verdict: the exit status, what the output says, and
        that a run which must stop at a diagnosis is not followed by another."""
        missing = [s for s in must if s not in text]
        present = [s for s in must_not if s in text]
        lines = text.rstrip().split("\n")
        last = lines[-1].strip() if lines else ""
        stopped = stops is None or last.startswith(stops)
        ok = status == want_status and not missing and not present and stopped
        cases.append(ok)
        print(f"selftest {'ok  ' if ok else 'FAIL'}  {title}: exit {status} (wanted {want_status})"
              + (f", output lacks {missing}" if missing else "") + (f", output has {present}" if present else "")
              + ("" if stopped else f", it did not stop at its diagnosis: the last line is {last[:90]!r}"),
              file=out)
        if not ok:
            print(text, file=out)

    def run_case(title, want_status, must=(), must_not=(), stops=None, cxx_=None, **kw):
        """The control on outcomes put over what the tree and the change really said."""
        buf = io.StringIO()
        kw.setdefault("build_test", once)
        kw.setdefault("changes", [kind])
        kw.setdefault("gate_flags", [f"-DBYOIO_INTERLEAVE_DEPTH={SELFTEST_DEPTH}"])
        status = control(cxx_ or cxx, out=buf, **kw)
        verdict(title, want_status, status, buf.getvalue(), must, must_not, stops)

    try:
        run_case("the tree and the first change are as they must be", 0,
                 must=["the test passed, ", "1 of 1 changes detected", f"invariant {kind[4]}"], must_not=["FAIL"])

        def passes(label, status, output, dep):
            return (0 if label == name else status), output, dep

        run_case("a gate that passes on the change does not detect it", 1, outcome_of=passes,
                 must=[f"{name}: the test PASSED on it", "0 of 1"], must_not=["control noticed"])

        def by_a_floor(label, status, output, dep):
            return status, output.replace(THE_FAILURE, "CHECK( 0 == 0 )") if label == name else output, dep

        run_case("a report that names the invariant, and a failure by a floor alone, is not detection", 1,
                 outcome_of=by_a_floor,
                 must=["the report names E", "did not fail by the check that holds the invariants"], must_not=["ok    a_"])

        def crashes(label, status, output, dep):
            return (139, "", dep) if label == name else (status, output, dep)

        run_case("a crash is not detection", 1, outcome_of=crashes,
                 must=["failed without a report (exit 139)"], must_not=["ok    a_"])

        def never_ends(label, status, output, dep):
            return (DID_NOT_RUN, "it did not end", dep) if label == name else (status, output, dep)

        run_case("a test that does not end is not detection", 1, outcome_of=never_ends,
                 must=["failed without a report"], must_not=["ok    a_"])

        def names_the_tree(label, status, output, dep):
            return status, output, f"gate.o: tests/x.cpp \\\n {REPO / CLIENT}\n" if label == name else dep

        run_case("a dependency file that names the tree's header and not the copy proves nothing", 2,
                 outcome_of=names_the_tree, must=["of the tree, not of the copy"], must_not=["ok    a_", "PASSED"])

        def the_tree_fails(label, status, output, dep):
            return (1 if label == "the tree" else status), output, dep

        run_case("a tree whose own test fails is no baseline", 2, outcome_of=the_tree_fails,
                 must=["did not pass on the tree itself"], must_not=["ok    the tree", "control noticed"])

        # A build of one label's that never ran, or that the compiler refused.
        # The control must stop at that and say it: a run refused for another
        # reason, by a check further on, has the right exit status for the wrong
        # diagnosis.
        def built_by(build_of_one_label):
            def build_(work, label, cxx_, overlay, source, gate_flags):
                if label == name:
                    return build_of_one_label()
                return once(work, label, cxx_, overlay, source, gate_flags)
            return build_

        def never_ran():
            return DID_NOT_RUN, "the compiler did not run: [Errno 12] Cannot allocate memory", None, ""

        run_case("a build the compiler never ran proves nothing, whatever the others said", 2, build_test=built_by(never_ran),
                 must=[f"the build did not run for {name}"], must_not=[f"{name}: invariant", "PASSED"],
                 stops=f"turn_interleave_control.py: the build did not run for {name}:")

        def the_trees_never_ran(work, label, cxx_, overlay, source, gate_flags):
            if label != "the tree":
                return once(work, label, cxx_, overlay, source, gate_flags)
            return never_ran()

        run_case("a tree whose build the compiler never ran is no baseline", 2, build_test=the_trees_never_ran,
                 must=["the build did not run for the tree"], must_not=["ok    ", "did not pass on the tree itself"],
                 stops="turn_interleave_control.py: the build did not run for the tree:")

        def refused():
            return 1, "In file included from tests/x.cpp:1:\nthe header:9:3: error: deliberate\n", None, ""

        run_case("a test that does not build against the change proves nothing", 2, build_test=built_by(refused),
                 must=[f"the test did not build against {name}"], must_not=[f"{name}: invariant", "PASSED"],
                 stops="the header:9:3: error: deliberate")

        def the_trees_refused(work, label, cxx_, overlay, source, gate_flags):
            if label != "the tree":
                return once(work, label, cxx_, overlay, source, gate_flags)
            return refused()

        run_case("a tree against which the test does not build is no baseline", 2, build_test=the_trees_refused,
                 must=["the test did not build against the tree"], must_not=["ok    "],
                 stops="the header:9:3: error: deliberate")

        run_case("a change looked for under another invariant is not detected", 1,
                 changes=[kind[:4] + ("A",)], must=["without naming A", "named: E"], must_not=["invariant A,"])

        def written(title, want_status, must=(), must_not=(), stops=None, **kw):
            """An outcome written whole: nothing is built of the tree's for it."""
            buf = io.StringIO()
            status = control(kw.pop("cxx", None) or cxx, out=buf, **kw)
            verdict(title, want_status, status, buf.getvalue(), must, must_not, stops)

        # A gate that explored nothing fails its own floors, on the tree
        # itself: the test's source with its subsets cut to none, built as the
        # control builds, not from the cache of the tree's own test. (Before
        # the depth was checked at compile time, a build at depth 0 was this
        # case.)
        cut = cache / "explores-nothing.cpp"
        line = "constexpr std::size_t kSubsets = 16;"
        source = (REPO / TEST).read_text()
        if source.count(line) != 1:
            raise SystemExit(f"turn_interleave_control.py: {TEST} carries '{line}' "
                             f"{source.count(line)} times, not once")
        cut.write_text(source.replace(line, "constexpr std::size_t kSubsets = 0;"))
        written("a gate that explored nothing (its subsets cut to none) is no baseline", 2,
                changes=[kind], source=cut, must=["did not pass on the tree itself"],
                must_not=["ok    the tree", "control noticed"])
        written("a change whose text is not in its header is stopped before any build", 2,
                changes=[("nowhere", CLIENT, "this text is in no header\n", "x\n", "E")],
                must=["nowhere: its text is in", "0 times, not once", "the control needs rewriting"], must_not=["ok    "],
                stops="turn_interleave_control.py: nowhere: its text is in")
        written("a compiler that is not there proves nothing", 2, cxx="/nonexistent/c++", changes=[kind],
                must=["did not run"], must_not=["ok    "],
                stops="turn_interleave_control.py: the crypto backend did not compile")
    finally:
        shutil.rmtree(cache, ignore_errors=True)

    # The reader of a dependency file: the copy named, the tree's file, nothing.
    def dep_of(*paths):
        """A dependency file as the compiler writes it: a target, and the files with a line continuation."""
        return "gate.o: tests/x.cpp \\\n " + " \\\n ".join(str(p) for p in paths) + "\n"

    copy, tree = Path("/w/overlay-x") / CLIENT, REPO / CLIENT
    verdicts = (opened(dep_of(copy), copy), opened(dep_of(tree), copy), opened("", copy))
    ok = verdicts == (True, False, False)
    cases.append(ok)
    print(f"selftest {'ok  ' if ok else 'FAIL'}  a dependency file names the copy, the tree's file or nothing: "
          f"{verdicts}", file=out)

    print(f"selftest: {sum(cases)} of {len(cases)} cases as they must be", file=out)
    return 0 if all(cases) else 1


def main(argv):
    ap = argparse.ArgumentParser(prog="turn_interleave_control.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", nargs="?", default="control", choices=["control", "selftest"])
    ap.add_argument("--cxx", default=DEFAULT_CXX)
    ap.add_argument("-j", "--jobs", type=int)
    a = ap.parse_args(argv)
    if a.command == "selftest":
        return selftest(a.cxx)
    return control(a.cxx, jobs=a.jobs)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
