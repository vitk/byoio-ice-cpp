#!/usr/bin/env python3
"""Interoperability of the long-term credential mechanism (RFC 8489,
Section 9.2) between this library and coturn, in both roles, over loopback
UDP. The user is alice, the realm example.org and the password secret, on
both sides.

This library's client and server are the two programs of interop_auth/. They
write every datagram that crosses a socket as hex (interop_auth/wire_log.hpp)
and nothing about what it means. Each scenario reads the wire with
interop_auth/stun_wire.py, a reader written from the RFC that shares nothing
with the library's decoder, and holds it to what the RFC asks; a program's
RESULT line is one observation among its datagrams, never the proof.

  0  this client, this server   The reader against the library, where the
                                shape is known: a challenge whose nonce
                                carries the cookie and that lists SHA-256
                                first is answered under MESSAGE-INTEGRITY-
                                SHA256, and so answered (Section 9.2.4,
                                Section 9.2.5). Both ends wrote the same
                                bytes.
  S1 coturn as a STUN server    This Binding succeeds. The challenge had no
     --lt-cred-mech             cookie and no list; the retry carried
     --secure-stun              USERNAME, REALM, NONCE and
                                MESSAGE-INTEGRITY, and neither password
                                attribute.
  S2 coturn as a TURN server    Allocate, CreatePermission, Refresh and
     --lt-cred-mech             Delete succeed under MESSAGE-INTEGRITY.
  S3 coturn, a nonce gone stale A Refresh and a Binding sent more than a
     --stale-nonce=1            second after the nonce they carry was issued
                                are answered 438 with a new NONCE; each is
                                retried once, and the retry succeeds.
  S4 coturn's client, our       turnutils_uclient answers our 401, whose
     server                     nonce carries the cookie and whose list
                                names SHA-256 first, with a request that
                                names neither attribute and is answered
                                under MESSAGE-INTEGRITY. It asks for
                                EVEN-PORT, which this server does not
                                provision (docs/conformance.md), so that
                                answer is 508: no allocation completes
                                with coturn's client, and nothing here
                                says one does.
  S5 the same, the nonce expired
                                The authenticated request is answered 438
                                with NONCE, REALM and the list; the client
                                retries with the new nonce and is answered
                                under MESSAGE-INTEGRITY.

coturn is a private process on a free loopback port, in a temporary
directory, started and stopped here. The system service is never touched.
Exit 77 only when turnserver or turnutils_uclient is not on PATH. Anything
else that goes wrong fails, with the logs of the scenario that failed.

    python3 tests/run_coturn_auth.py <auth_client> <auth_server>
"""
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "interop_auth"))
import stun_wire  # noqa: E402

# The reader is an instrument, so its own check() is run first and must find
# at least the claims it found on 2026-12-12: one emptied of them is noticed.
READER_CLAIMS_AT_LEAST = 45
# A nonce coturn issues lives --stale-nonce seconds, one here; this is longer.
STALE_AFTER = 2.5
REALM = "example.org"
USER = "alice"
# How long a program may take. The TURN client of S3 waits STALE_AFTER first.
CLIENT_TIMEOUT = 20
UCLIENT_TIMEOUT = 30
SERVER_SECONDS = "40"
TURNS = ["Allocated", "PermissionOk", "AllocationRefreshed", "AllocationClosed"]

stun = stun_wire


class Failure(Exception):
    """A scenario did not hold; the message says what was seen instead."""


def require(condition, what):
    if not condition:
        raise Failure(what)


class Log:
    """What one program wrote: its datagrams as bytes and as the reader reads
    them, its EVENT lines and its RESULT line."""

    def __init__(self, text):
        self.text = text
        self.lines = text.splitlines()
        self.raw = []  # (way, socket, bytes)
        for line in self.lines:
            parts = line.split(" ", 2)
            if len(parts) == 3 and parts[0] in ("SEND", "RECV"):
                self.raw.append((parts[0], parts[1], bytes.fromhex(parts[2])))
        self.datagrams = [(way, name, stun.read(data)) for way, name, data in self.raw]
        self.events = [line.removeprefix("EVENT ") for line in self.lines if line.startswith("EVENT ")]
        self.result = next((line for line in self.lines if line.startswith("RESULT ")), "")

    def of(self, way, name):
        """The messages that crossed socket `name` that way, in order."""
        return [message for a_way, a_name, message in self.datagrams if (a_way, a_name) == (way, name)]

    def kinds(self):
        """The kinds of its `EVENT turn` lines, in order."""
        return [event.split()[1] for event in self.events if event.startswith("turn ")]


def exchanges(log, name, request_way):
    """What one side saw on socket `name`, as (request, response) pairs in
    the order the requests came. A response is a success or an error message
    whose transaction id is that of the request it follows (RFC 8489,
    Section 5). A retransmitted request counts once; an indication, which is
    answered by nothing, counts for none."""
    pairs, request = [], None
    for way, a_name, message in log.datagrams:
        if a_name != name or not isinstance(message, stun.Message):
            continue
        if way == request_way:
            if message.cls != 0:
                continue
            if request is not None and message.txn == request.txn:
                continue  # a retransmission
            require(request is None, f"{name}: no answer to {request}")
            request = message
        elif message.cls in (2, 3):
            require(request is not None, f"{name}: a response to a request that did not come: {message}")
            require(message.txn == request.txn, f"{name}: answered with another transaction id than it was asked: {message}")
            pairs.append((request, message))
            request = None
    require(request is None, f"{name}: no answer to {request}")
    return pairs


def is_our_challenge(message, code):
    """A 401 or a 438 of this library's server (RFC 8489, Section 9.2.4):
    ERROR-CODE, REALM, a NONCE whose cookie announces Password algorithms
    (Section 9.2) and PASSWORD-ALGORITHMS, SHA-256 first."""
    return (
        isinstance(message, stun.Message)
        and message.cls == 3
        and message.error_code() == code
        and message.text(stun.REALM) == REALM
        and message.nonce_announces_password_algorithms()
        and [algorithm for algorithm, _ in message.password_algorithms() or []] == [stun.SHA256, stun.MD5]
    )


def is_legacy_retry(request, challenge):
    """A request as a client that signs with MESSAGE-INTEGRITY answers a
    challenge (Section 9.2.5): USERNAME, the challenge's REALM and NONCE,
    MESSAGE-INTEGRITY -- and no other integrity or password attribute."""
    return (
        request.cls == 0
        and request.text(stun.USERNAME) == USER
        and request.value(stun.REALM) == challenge.value(stun.REALM)
        and request.value(stun.NONCE) == challenge.value(stun.NONCE)
        and request.has(stun.MESSAGE_INTEGRITY)
        and not request.has(stun.MESSAGE_INTEGRITY_SHA256)
        and not request.has(stun.PASSWORD_ALGORITHM)
        and not request.has(stun.PASSWORD_ALGORITHMS)
    )


def is_negotiated_retry(request, challenge):
    """A request as a client that negotiated answers a challenge that listed
    password algorithms (Section 9.2.5): the list as it came, the algorithm
    chosen from it, and MESSAGE-INTEGRITY-SHA256 alone."""
    return (
        request.cls == 0
        and request.text(stun.USERNAME) == USER
        and request.value(stun.REALM) == challenge.value(stun.REALM)
        and request.value(stun.NONCE) == challenge.value(stun.NONCE)
        and request.password_algorithms() == challenge.password_algorithms()
        and request.password_algorithm() == challenge.password_algorithms()[0][0]
        and request.has(stun.MESSAGE_INTEGRITY_SHA256)
        and not request.has(stun.MESSAGE_INTEGRITY)
    )


def signed_with(message, attribute):
    """A success or an error signed with `attribute` and with no other."""
    other = stun.MESSAGE_INTEGRITY if attribute == stun.MESSAGE_INTEGRITY_SHA256 else stun.MESSAGE_INTEGRITY_SHA256
    return message.cls in (2, 3) and message.has(attribute) and not message.has(other)


def is_coturn_challenge(message):
    """coturn's 401 to a bare request: a NONCE with no cookie, a REALM, and
    no PASSWORD-ALGORITHMS -- coturn 4.6.1 offers no password algorithm."""
    return (
        message.cls == 3
        and message.error_code() == 401
        and message.text(stun.REALM) == REALM
        and bool(message.value(stun.NONCE))
        and message.nonce_features() is None
        and message.password_algorithms() is None
    )


def is_coturn_stale(message, old):
    """coturn's 438 to a request that carried the nonce `old`: a new NONCE
    and a REALM, as Section 9.2.4 asks of a 438, and -- what coturn does,
    not what the RFC asks -- no list and nothing signed."""
    return (
        message.cls == 3
        and message.error_code() == 438
        and message.value(stun.NONCE) is not None
        and message.value(stun.NONCE) != old
        and message.text(stun.REALM) == REALM
        and message.password_algorithms() is None
        and not message.has(stun.MESSAGE_INTEGRITY)
        and not message.has(stun.MESSAGE_INTEGRITY_SHA256)
    )


def is_refused_even_port(request, response):
    """What this server answers an authenticated request of coturn's client
    that asks for EVEN-PORT: 508 (RFC 8656, Section 7.2, step 8, a request
    the server cannot satisfy), signed with MESSAGE-INTEGRITY because the
    request named neither password attribute (RFC 8489, Section 9.2.4)."""
    return (
        request.has(stun.EVEN_PORT)
        and response.cls == 3
        and response.error_code() == 508
        and signed_with(response, stun.MESSAGE_INTEGRITY)
    )


def same_wire(one, one_socket, other, other_socket):
    """Whether two logs wrote the same bytes: what one sent, the other
    received, and the other way, in order."""
    return [(way, data) for way, name, data in one.raw if name == one_socket] == [
        ("RECV" if way == "SEND" else "SEND", data) for way, name, data in other.raw if name == other_socket
    ]


# ---- the programs and the fixture -------------------------------------------------


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# What the scenario being run wrote, to be printed if it fails.
written = []


def run_client(path, args, timeout=CLIENT_TIMEOUT):
    result = subprocess.run([str(path), *args], capture_output=True, text=True, timeout=timeout)
    written.append((" ".join([path.name, *args]), result.stdout + result.stderr))
    return Log(result.stdout + result.stderr)


def run_uclient(uclient, port):
    """coturn's own TURN client against our TURN port: two messages, to
    itself through the relay."""
    args = [uclient, "-u", USER, "-w", "secret", "-p", str(port), "-n", "2", "-y", "127.0.0.1"]
    result = subprocess.run(args, capture_output=True, text=True, timeout=UCLIENT_TIMEOUT)
    written.append((" ".join(args), result.stdout + result.stderr))
    return result.returncode


def wait_until_ready(process, read, what, seconds=10):
    """The first line of the log that says READY, once it is there. Fails
    when the process ends first, or when `seconds` pass."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        lines = read().splitlines()
        require(process.poll() is None, f"{what} ended before it was ready:\n" + "\n".join(lines))
        for line in lines:
            if line.startswith("READY "):
                return line
        time.sleep(0.05)
    raise Failure(f"{what} was not ready in {seconds} s:\n" + read())


class OurServer:
    """auth_server on two free loopback ports, ended by closing its stdin.
    Its log is what `log` returns, while it runs and after it has ended.

    The log file is opened twice: once for the program to write, which
    shares the file's position with it, and once for each read here, which
    shares it with nobody. A handle that is written through and read from
    sees nothing the program wrote: the writing moved the position past it,
    and seeking back would have the program overwrite from the start."""

    def __init__(self, path, *options):
        self.path, self.options = path, options
        self.log_path = None

    @property
    def log(self):
        """What the program wrote so far, read."""
        return Log(self.read())

    def read(self):
        """The log so far, as a function: for wait_until_ready()."""
        if self.log_path is None:
            return ""
        try:
            return self.log_path.read_text(errors="replace")
        except OSError:
            return ""

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="byoio-auth-")
        self.log_path = pathlib.Path(self.directory.name) / "server.log"
        with self.log_path.open("w") as output:
            self.process = subprocess.Popen(
                [str(self.path), "0", "0", SERVER_SECONDS, *self.options],
                stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT, text=True,
            )
        try:
            ready = wait_until_ready(self.process, self.read, "auth_server")
        except BaseException:
            self.__exit__(None, None, None)
            raise
        ports = dict(part.split("=") for part in ready.split()[1:])
        self.turn, self.stun = int(ports["turn"]), int(ports["stun"])
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        written.append(("auth_server", self.read()))
        self.directory.cleanup()


class Coturn:
    """A private coturn on a free loopback port, with the one user, ready to
    answer a Binding. Stopped when the with-block ends."""

    def __init__(self, turnserver, stale_nonce=None, secure_stun=False):
        self.turnserver, self.stale_nonce, self.secure_stun = turnserver, stale_nonce, secure_stun

    def __enter__(self):
        self.port = free_port()
        self.directory = tempfile.TemporaryDirectory(prefix="byoio-coturn-")
        root = pathlib.Path(self.directory.name)
        config = root / "turnserver.conf"
        config.write_text("\n".join([
            "listening-ip=127.0.0.1", "relay-ip=127.0.0.1", f"listening-port={self.port}",
            f"realm={REALM}", "lt-cred-mech", f"user={USER}:secret", "allow-loopback-peers",
            "no-cli", "no-dtls", "no-tls", "relay-threads=1", "no-tcp-relay",
            *([f"stale-nonce={self.stale_nonce}"] if self.stale_nonce is not None else []),
            *(["secure-stun"] if self.secure_stun else []),
            "log-file=stdout", "simple-log", f"userdb={root / 'users.sqlite'}", f"pidfile={root / 'pid'}",
        ]) + "\n")
        self.log_path = root / "server.log"
        with self.log_path.open("w") as output:
            self.process = subprocess.Popen(
                [self.turnserver, "-c", str(config)], stdout=output, stderr=subprocess.STDOUT, cwd=root,
            )
        try:
            self._wait_for_answer()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _log(self):
        try:
            return self.log_path.read_text(errors="replace")
        except OSError:
            return "(no log)"

    def _wait_for_answer(self):
        """Sends a bare Binding until coturn answers it with any datagram."""
        request = struct.pack(">HHI", stun.type_of(stun.BINDING, 0), 0, stun.MAGIC) + os.urandom(12)
        until = time.monotonic() + 10
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(0.2)
            while time.monotonic() < until:
                require(self.process.poll() is None, "coturn ended before it answered:\n" + self._log())
                try:
                    probe.sendto(request, ("127.0.0.1", self.port))
                    probe.recv(2048)
                    return
                except OSError:
                    time.sleep(0.05)
        raise Failure("coturn did not answer a Binding in 10 s:\n" + self._log())

    def __exit__(self, *_):
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        written.append((f"turnserver on {self.port}", self._log()))
        self.directory.cleanup()


# ---- the scenarios ----------------------------------------------------------------


def check_legacy_session(bare, challenge, authenticated, answer, name):
    """One allocation attempt of coturn's client as our server saw it: a
    bare Allocate answered with our 401, and a retry that names neither
    password attribute, answered under MESSAGE-INTEGRITY."""
    require(bare.cls == 0 and bare.method == stun.ALLOCATE and not bare.has(stun.USERNAME), f"{name}: the bare Allocate: {bare}")
    require(is_our_challenge(challenge, 401), f"{name}: our 401: {challenge}")
    require(is_legacy_retry(authenticated, challenge), f"{name}: coturn's retry: {authenticated}")
    require(is_refused_even_port(authenticated, answer), f"{name}: our answer to it: {answer}")


def scenario_ours(client, server, turnserver, uclient):
    with OurServer(server) as ours:
        binding = run_client(client, ["binding", str(ours.stun)])
        require(binding.result.startswith("RESULT ok binding"), f"0: the Binding client: {binding.result!r}")
        pairs = exchanges(ours.log, "stun", "RECV")
        require(len(pairs) == 2, f"0: {len(pairs)} requests reached the STUN socket, two wanted")
        bare, challenge = pairs[0]
        require(bare.cls == 0 and bare.method == stun.BINDING and not bare.has(stun.USERNAME), f"0: the first request: {bare}")
        require(is_our_challenge(challenge, 401), f"0: the challenge: {challenge}")
        retry, success = pairs[1]
        require(is_negotiated_retry(retry, challenge), f"0: the retry: {retry}")
        require(
            signed_with(success, stun.MESSAGE_INTEGRITY_SHA256) and success.cls == 2 and success.has(stun.XOR_MAPPED_ADDRESS),
            f"0: the answer to the retry: {success}",
        )

        turn = run_client(client, ["turn", str(ours.turn)])
        require(turn.result == "RESULT ok turn", f"0: the TURN client: {turn.result!r}")
        require(turn.kinds() == TURNS, f"0: the TURN client's events: {turn.kinds()}")
        pairs = exchanges(ours.log, "turn", "RECV")
        methods = [request.method_name for request, _ in pairs]
        require(methods == ["Allocate", "Allocate", "CreatePermission", "Refresh", "Refresh"], f"0: the TURN requests: {methods}")
        require(not pairs[0][0].has(stun.USERNAME) and is_our_challenge(pairs[0][1], 401), f"0: the TURN challenge: {pairs[0][1]}")
        for request, response in pairs[1:]:
            require(is_negotiated_retry(request, pairs[0][1]), f"0: the TURN retry: {request}")
            require(signed_with(response, stun.MESSAGE_INTEGRITY_SHA256) and response.cls == 2, f"0: the TURN answer: {response}")
        require(same_wire(binding, "client", ours.log, "stun"), "0: the two ends of the Binding did not write the same bytes")
        require(same_wire(turn, "client", ours.log, "turn"), "0: the two ends of the allocation did not write the same bytes")
        return "every challenge listed SHA-256 first and was answered under MESSAGE-INTEGRITY-SHA256; both ends wrote the same bytes"


def scenario_stun(client, server, turnserver, uclient):
    with Coturn(turnserver, secure_stun=True) as coturn:
        log = run_client(client, ["binding", str(coturn.port)])
        require(log.result.startswith("RESULT ok binding"), f"S1: the client: {log.result!r}")
        pairs = exchanges(log, "client", "SEND")
        require(len(pairs) == 2 and len(log.of("SEND", "client")) == 2, f"S1: {len(log.of('SEND', 'client'))} requests")
        bare, challenge = pairs[0]
        require(bare.cls == 0 and bare.method == stun.BINDING and not bare.has(stun.USERNAME), f"S1: the first request: {bare}")
        require(is_coturn_challenge(challenge), f"S1: coturn's challenge: {challenge}")
        retry, success = pairs[1]
        require(is_legacy_retry(retry, challenge), f"S1: the retry: {retry}")
        require(
            signed_with(success, stun.MESSAGE_INTEGRITY) and success.cls == 2 and success.has(stun.XOR_MAPPED_ADDRESS),
            f"S1: the answer: {success}",
        )
        return f"coturn's SOFTWARE is {challenge.text(stun.SOFTWARE)}"


def scenario_turn(client, server, turnserver, uclient):
    with Coturn(turnserver) as coturn:
        log = run_client(client, ["turn", str(coturn.port)])
        require(log.result == "RESULT ok turn", f"S2: the client: {log.result!r}")
        require(log.kinds() == TURNS, f"S2: the client's events: {log.kinds()}")
        pairs = exchanges(log, "client", "SEND")
        methods = [request.method_name for request, _ in pairs]
        require(methods == ["Allocate", "Allocate", "CreatePermission", "Refresh", "Refresh"], f"S2: the requests: {methods}")
        require(not pairs[0][0].has(stun.USERNAME) and is_coturn_challenge(pairs[0][1]), f"S2: coturn's challenge: {pairs[0][1]}")
        for request, response in pairs[1:]:
            require(is_legacy_retry(request, pairs[0][1]), f"S2: the request: {request}")
            require(signed_with(response, stun.MESSAGE_INTEGRITY) and response.cls == 2, f"S2: the answer: {response}")
        return f"{len(pairs) - 1} requests under MESSAGE-INTEGRITY, each answered so"


def scenario_stale(client, server, turnserver, uclient):
    wait = str(int(STALE_AFTER * 1000))
    with Coturn(turnserver, stale_nonce=1, secure_stun=True) as coturn:
        # The TURN client waits before its Refresh.
        turn = run_client(
            client, ["turn", str(coturn.port), "--wait-before-refresh", wait], timeout=CLIENT_TIMEOUT + STALE_AFTER
        )
        require(turn.result == "RESULT ok turn", f"S3: the TURN client: {turn.result!r}")
        require(turn.kinds() == TURNS, f"S3: the TURN client's events: {turn.kinds()}")
        pairs = exchanges(turn, "client", "SEND")
        methods = [request.method_name for request, _ in pairs]
        require(
            methods == ["Allocate", "Allocate", "CreatePermission", "Refresh", "Refresh", "Refresh"], f"S3: the TURN requests: {methods}"
        )
        stale, renewed = pairs[3]
        require(
            stale.method == stun.REFRESH and stale.value(stun.NONCE) == pairs[0][1].value(stun.NONCE),
            f"S3: the Refresh after the wait: {stale}",
        )
        require(is_coturn_stale(renewed, stale.value(stun.NONCE)), f"S3: coturn's answer to it: {renewed}")
        retry, success = pairs[4]
        require(
            retry.method == stun.REFRESH and retry.value(stun.NONCE) == renewed.value(stun.NONCE) and is_legacy_retry(retry, renewed),
            f"S3: the retry: {retry}",
        )
        require(signed_with(success, stun.MESSAGE_INTEGRITY) and success.cls == 2, f"S3: the answer to the retry: {success}")
        # No third challenge: the Delete carries the renewed nonce, and is
        # answered a success.
        delete, closed = pairs[5]
        require(
            delete.method == stun.REFRESH
            and delete.value(stun.NONCE) == renewed.value(stun.NONCE)
            and delete.value(stun.LIFETIME) == bytes(4)
            and closed.cls == 2,
            f"S3: the Delete: {delete}, answered {closed}",
        )

        # A Binding from the nonce a former transaction was given.
        first = run_client(client, ["binding", str(coturn.port)])
        require(first.result.startswith("RESULT ok binding"), f"S3: the first Binding: {first.result!r}")
        challenge = exchanges(first, "client", "SEND")[0][1]
        time.sleep(STALE_AFTER)
        second = run_client(
            client,
            ["binding", str(coturn.port), "--realm", challenge.text(stun.REALM), "--nonce", challenge.text(stun.NONCE)],
        )
        require(second.result.startswith("RESULT ok binding"), f"S3: the second Binding: {second.result!r}")
        pairs = exchanges(second, "client", "SEND")
        require(
            len(pairs) == 2 and len(second.of("SEND", "client")) == 2,
            f"S3: {len(second.of('SEND', 'client'))} requests in the second Binding",
        )
        stale, renewed = pairs[0]
        require(stale.value(stun.NONCE) == challenge.value(stun.NONCE), f"S3: the Binding from the old nonce: {stale}")
        require(is_coturn_stale(renewed, stale.value(stun.NONCE)), f"S3: coturn's answer to it: {renewed}")
        retry, success = pairs[1]
        require(is_legacy_retry(retry, renewed) and retry.method == stun.BINDING, f"S3: the retry: {retry}")
        require(signed_with(success, stun.MESSAGE_INTEGRITY) and success.cls == 2, f"S3: the answer to the retry: {success}")
        return "the Refresh and the Binding each met one 438, and one retry succeeded after each"


def scenario_uclient(server, uclient, name, *options):
    with OurServer(server, *options) as ours:
        code = run_uclient(uclient, ours.turn)
        pairs = exchanges(ours.log, "turn", "RECV")
        if not options:
            # An odd count is a request left unanswered, which the count
            # below refuses.
            sessions = list(zip(pairs[0::2], pairs[1::2], strict=False))
            require(sessions and len(pairs) % 2 == 0, f"S4: {len(pairs)} requests reached the server")
            for (bare, challenge), (authenticated, answer) in sessions:
                check_legacy_session(bare, challenge, authenticated, answer, "S4")
            authenticated = len(sessions)
        else:
            require(len(pairs) >= 3 and len(pairs) % 2 == 1, f"S5: {len(pairs)} requests reached the server")
            bare, challenge = pairs[0]
            require(bare.cls == 0 and bare.method == stun.ALLOCATE and not bare.has(stun.USERNAME), f"S5: the bare Allocate: {bare}")
            require(is_our_challenge(challenge, 401), f"S5: our 401: {challenge}")
            stale, renewed = pairs[1]
            require(is_legacy_retry(stale, challenge), f"S5: coturn's first retry: {stale}")
            require(
                is_our_challenge(renewed, 438) and renewed.value(stun.NONCE) != challenge.value(stun.NONCE),
                f"S5: our answer to the expired nonce: {renewed}",
            )
            retry, answer = pairs[2]
            require(is_legacy_retry(retry, renewed), f"S5: coturn's retry after the 438: {retry}")
            require(is_refused_even_port(retry, answer), f"S5: our answer to it: {answer}")
            later = list(zip(pairs[3::2], pairs[4::2], strict=False))
            require(len(pairs) == 3 + 2 * len(later), f"S5: a request of a later attempt unanswered")
            for (bare, challenge), (authenticated, answer) in later:
                check_legacy_session(bare, challenge, authenticated, answer, "S5")
            authenticated = 2 + len(later)
        refused = f"{authenticated} of its authenticated Allocates, each answered 508 for EVEN-PORT (its exit status {code})"
        if options:
            return f"the client retried the 438 with the renewed nonce at once; {refused}"
        return refused


def scenario_uclient_plain(client, server, turnserver, uclient):
    return scenario_uclient(server, uclient, "S4")


def scenario_uclient_expired(client, server, turnserver, uclient):
    return scenario_uclient(server, uclient, "S5", "--nonce-expires-after-first-challenge")


SCENARIOS = [
    ("0 this client and this server", scenario_ours),
    ("S1 coturn as a STUN server", scenario_stun),
    ("S2 coturn as a TURN server", scenario_turn),
    ("S3 coturn, a nonce gone stale", scenario_stale),
    ("S4 coturn's client, our server", scenario_uclient_plain),
    ("S5 the same, the nonce expired", scenario_uclient_expired),
]


def show(text):
    """A program's log, each datagram as the reader reads it."""
    for line in text.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[0] in ("SEND", "RECV"):
            try:
                print(f"    {parts[0]} {parts[1]} {stun.describe(bytes.fromhex(parts[2]))}")
            except ValueError:
                print(f"    {line[:200]}")
        else:
            print(f"    {line[:200]}")


def main():
    if len(sys.argv) != 3:
        print("usage: run_coturn_auth.py <auth_client> <auth_server>", file=sys.stderr)
        return 2
    client, server = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    turnserver, uclient = shutil.which("turnserver"), shutil.which("turnutils_uclient")
    if not (turnserver and uclient):
        print("SKIP: the coturn authentication interoperability needs turnserver and turnutils_uclient on PATH")
        return 77
    claims = stun.check()
    require(claims >= READER_CLAIMS_AT_LEAST, f"the reader's check() found {claims} claims, {READER_CLAIMS_AT_LEAST} wanted")
    print(f"coturn-auth: the reader held {claims} claims")

    failed = 0
    for label, scenario in SCENARIOS:
        written.clear()
        started = time.monotonic()
        try:
            seen = scenario(client, server, turnserver, uclient)
            print(f"coturn-auth: {label}: ok ({seen})")
        except (Failure, stun.WireError, subprocess.TimeoutExpired) as error:
            failed += 1
            print(f"coturn-auth: {label}: FAILED: {error}")
            for what, text in written:
                print(f"  --- {what}")
                show(text)
        print(f"coturn-auth:   {time.monotonic() - started:.1f} s")
    print(f"coturn-auth: {len(SCENARIOS) - failed} of {len(SCENARIOS)} scenarios ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
