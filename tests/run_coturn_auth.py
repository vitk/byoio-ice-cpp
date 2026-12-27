#!/usr/bin/env python3
"""Interoperability of the long-term credential mechanism (RFC 8489,
Section 9.2), and of an allocation made under it (RFC 8656, Section 7.2):
between this library and coturn, in both roles, over loopback UDP; and, for
what coturn does not implement, with a peer written from the RFC. The user is
alice, the realm example.org and the password secret, on every side.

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
                                under MESSAGE-INTEGRITY. It asks for a
                                reserved pair of ports, EVEN-PORT with the R
                                bit, which this server does not provision
                                (docs/conformance.md), so that answer is
                                508.
  S5 the same, the nonce expired
                                The authenticated request is answered 438
                                with NONCE, REALM and the list; the client
                                retries with the new nonce and is answered
                                under MESSAGE-INTEGRITY, 508 again.
  S6 the same with -c, an even  The client asks, by a coin of its own for
     port                       each Allocate, for an even relayed port alone
                                or for none in particular. Each is granted,
                                on an even port when one was asked for, and
                                the client goes on using the allocation, as
                                it does only after checking the success's
                                integrity (read in its 4.6.1 source).
  S7 the same, the nonce expired
                                As S6, once past a 438: the retry with the
                                new nonce completes the allocation.
  S8 coturn, our client asks
     for an even port            This library's client asks for an even
                                 relayed port (RFC 8656, Section 7.1): its
                                 Allocate carries EVEN-PORT with R = 0
                                 before and after the challenge, and
                                 coturn's success is signed with
                                 MESSAGE-INTEGRITY and on an even port, with
                                 no token; the client reports that address.
  S9 coturn, our client asks
     for a reserved pair, then
     for the port it reserved    With the R bit: an even port and a
                                 RESERVATION-TOKEN of eight bytes; an
                                 Allocate from another socket carrying that
                                 token, and no EVEN-PORT or
                                 REQUESTED-ADDRESS-FAMILY, gets the port one
                                 above (Section 7.2).
  S10 our server, our client
     asks for an even port       The same request to this server: answered
                                 under MESSAGE-INTEGRITY-SHA256, on an even
                                 port; both ends wrote the same bytes.
  S11 the same, the R bit and
     a token: 508                This server provisions no reserved pair:
                                 the R bit and a RESERVATION-TOKEN are each
                                 answered 508, and the client reports it.
  S12 the same, a relay that
     draws a port already taken  No socket of this server shares a port with
                                 another: UdpSocket binds exclusively, so a
                                 bind to a listening socket's port, or to
                                 another relay's, is refused. Made to bind
                                 each relay there before a free port, each
                                 refusal is said in the server's own words
                                 (the error by its value, whatever the system
                                 calls it), a try said otherwise is refused,
                                 and the server answers on after a relay
                                 tried its port.
coturn's client chooses its channel numbers from 0x4000 through 0x7FFF, the
range of RFC 5766. RFC 8656, Section 12.2 allows 0x4000 through 0x4FFF and
asks for a 400 outside it, which is this server's answer, so most runs of the
client end at their first ChannelBind with the exit status 255. Each
ChannelBind is held to its own number, and the exit status is not read as a
verdict. The client does not look at the port it was relayed to: that port is
read here, off the wire.

coturn is a private process on a free loopback port, in a temporary
directory, started and stopped here. The system service is never touched.

The password algorithms of RFC 8489 -- PASSWORD-ALGORITHMS,
PASSWORD-ALGORITHM and MESSAGE-INTEGRITY-SHA256 -- have no third-party
implementation to run against: coturn, STUNTMAN, pion/stun and webrtc-rs/stun
have none. They are read and written by interop_auth/rfc8489_peer.py, a peer
written from the RFC's text alone that never reads this library's headers: a
server that verifies this library's requests with its own HMAC and signs what
this library's clients must verify, and a client whose writing this library's
servers must verify and whose HMAC reads this library's signatures. Its
check() is run first, as the reader's is. Its independence is partial -- the
code and the codec are its own, the reader of the RFC is the same one -- and
docs/conformance.md says so. Its Allocate success carries what RFC 8656,
Section 7.2 has it carry; made to leave XOR-MAPPED-ADDRESS out, it is what
holds this library's TURN client to refusing that success (P13).

  P1 a foreign server lists     This Binding client names SHA-256, the first
     SHA-256 first               on the list; the foreign server verifies its
                                 MESSAGE-INTEGRITY-SHA256 with its own HMAC
                                 and answers signed, and the client accepts.
  P2 the same, our TURN client   Allocate, CreatePermission, Refresh and
                                 Delete, each verified by the foreign
                                 server's HMAC and each answered so.
  P3 a foreign server lists     The first algorithm supported on the list is
     MD5 first                   named, MD5, and the request is signed with
                                 MESSAGE-INTEGRITY-SHA256 under the MD5 key.
  P4 a foreign server lists     The algorithm nobody can derive a key under
     one nobody here knows       is passed over; the list goes back as it
                                 came.
  P5 a 438 under SHA-256         The 438 carries a new NONCE, the REALM and
                                 the list; the retry carries them back and is
                                 verified.
  P6 a 438 without the list      The new NONCE announces password algorithms
                                 and no list came: the client does not
                                 retry.
  P7 a bid-down challenge        A 401 whose nonce cookie announces password
                                 algorithms and lists none. One request
                                 reaches the server, from the Binding client
                                 and from the TURN client.
  P8 a list with nothing a key   The other MUST NOT retry of Section 9.2.5,
     can be derived under        on both clients.
  P9 a forged success            A foreign server signing with another
                                 password's key: every answer is discarded,
                                 the retransmissions go on, and each client
                                 ends reporting that integrity was violated.
 P10 our server's offer          A foreign client answers this server's
                                 challenge with its own writing, and its own
                                 HMAC verifies this server's signed success:
                                 a Binding.
 P11 the same, an allocation     Allocate, CreatePermission and a Refresh
                                 that deletes, each answer verified by the
                                 foreign client.
 P12 what our server refuses     The foreign client's requests sent wrong on
                                 purpose, to both servers: a list other than
                                 the one its nonce was issued with and an
                                 algorithm not on the list are each a 400; a
                                 signature of another password is a 401 with
                                 a nonce and the list, nothing signed.
 P13 an Allocate success        The foreign server leaves XOR-MAPPED-ADDRESS
     without XOR-MAPPED-ADDRESS  out of a success RFC 8656, Section 7.2 has
                                 it carry. The client fails the Allocate on
                                 that success, naming the attribute, and
                                 writes nothing after it. Until the peer
                                 carried the attribute this was the success
                                 of every scenario against it, and the client
                                 took it for an allocation.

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
import rfc8489_peer as peer  # noqa: E402

# The reader and the peer are instruments, so their own check() is run first
# and must find at least the claims each found when it was last added to: the
# reader's on 2026-12-13, the peer's on 2026-12-19. One emptied of them is
# noticed.
READER_CLAIMS_AT_LEAST = 55
PEER_CLAIMS_AT_LEAST = 58
# A nonce coturn issues lives --stale-nonce seconds, one here; this is longer.
STALE_AFTER = 2.5
REALM = "example.org"
USER = "alice"
# How long a program may take. The TURN client of S3 waits STALE_AFTER first.
CLIENT_TIMEOUT = 20
UCLIENT_TIMEOUT = 30
SERVER_SECONDS = "40"
# coturn's client with -c asks for an even relayed port by a coin of its own,
# for each Allocate: a run may ask for none. Runs are repeated until a few
# did, and no longer than this many allocates, runs or seconds: a fair coin
# asks for one four times or less in 32 allocates one time in 103,621. Five
# is also the count a relay adapter that does not retry its bind is held to:
# the system gives an even port about half the time, so such an adapter hands
# out an odd one within five asks all but one time in 32. The seconds stand
# behind the allocates and the runs, for a machine where a run is slow: a run
# makes three Allocates, and it takes seven or eight whole sessions of the
# client in a row -- 5.4 to 6.3 s each here, three runs in twenty-one whole --
# for 40 s to pass with fewer than 32 Allocates made, which with the coin is
# less than one time in a hundred million. At 20 s four whole sessions in a
# row were enough; by a simulation of the caps on these timings, one scenario
# in about 4,000 ended red for no reason, and at 40 s the seconds add nothing
# to the allocates' own odds.
EVEN_PORT_ASKED_AT_LEAST = 5
EVEN_PORT_ALLOCATES_AT_MOST = 32
EVEN_PORT_RUNS_AT_MOST = 11
EVEN_PORT_SECONDS_AT_MOST = 40
UCLIENT_EVEN_PORT = ("-c",)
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


def port_asked(request):
    """What an Allocate asks of the relayed port (RFC 8656, Section 7.2): a
    reserved pair, EVEN-PORT with the R bit; an even port, EVEN-PORT with
    R = 0; or any port, no EVEN-PORT. The bits after R are ignored (Section
    18.7)."""
    value = request.value(stun.EVEN_PORT)
    if value is None:
        return "any"
    require(len(value) == 1, f"8656 18.7: EVEN-PORT is one byte, not {value.hex()}")
    return "reserved" if value[0] & 0x80 else "even"


def is_refused_reservation(request, response):
    """What this server answers an authenticated Allocate of coturn's client
    that asks for a reserved pair of ports: 508 (RFC 8656, Section 7.2, step
    8, a request the server cannot satisfy), signed with MESSAGE-INTEGRITY
    because the request named neither password attribute (RFC 8489, Section
    9.2.4)."""
    return (
        port_asked(request) == "reserved"
        and response.cls == 3
        and response.error_code() == 508
        and signed_with(response, stun.MESSAGE_INTEGRITY)
    )


def is_granted(request, response):
    """What this server answers an authenticated Allocate of coturn's client
    that asks for an even relayed port or for none in particular: a success
    signed with MESSAGE-INTEGRITY whose XOR-RELAYED-ADDRESS is on an even
    port when one was asked for (RFC 8656, Section 7.2), and which carries no
    RESERVATION-TOKEN, which only a reservation brings."""
    relayed = response.address(stun.XOR_RELAYED_ADDRESS)
    return (
        response.cls == 2
        and signed_with(response, stun.MESSAGE_INTEGRITY)
        and relayed is not None
        and (port_asked(request) == "any" or relayed[1] % 2 == 0)
        and not response.has(stun.RESERVATION_TOKEN)
    )


# The channel numbers RFC 8656, Section 12.2 binds; it asks for a 400 for any
# other, the range having been cut from RFC 5766's.
CHANNEL_FIRST, CHANNEL_LAST = 0x4000, 0x4FFF


def is_bound_as_asked(request, response, challenge):
    """Whether this server's answer to a ChannelBind is the one its channel
    number asks for (RFC 8656, Section 12.2): 0x4000 through 0x4FFF is bound,
    any other number is a 400. Either is signed with MESSAGE-INTEGRITY, as
    the request named neither password attribute."""
    if not (request.method == stun.CHANNEL_BIND and is_legacy_retry(request, challenge)):
        return False
    number = request.channel_number()
    if number is not None and CHANNEL_FIRST <= number <= CHANNEL_LAST:
        return response.cls == 2 and signed_with(response, stun.MESSAGE_INTEGRITY)
    return response.cls == 3 and response.error_code() == 400 and signed_with(response, stun.MESSAGE_INTEGRITY)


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


def run_uclient(uclient, port, *extra):
    """coturn's own TURN client against our TURN port: two messages, to
    itself through the relay, with `extra` on its command line."""
    args = [uclient, "-u", USER, "-w", "secret", "-p", str(port), "-n", "2", "-y", "127.0.0.1", *extra]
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
    require(is_refused_reservation(authenticated, answer), f"{name}: our answer to it: {answer}")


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
            require(is_refused_reservation(retry, answer), f"S5: our answer to it: {answer}")
            later = list(zip(pairs[3::2], pairs[4::2], strict=False))
            require(len(pairs) == 3 + 2 * len(later), f"S5: a request of a later attempt unanswered")
            for (bare, challenge), (authenticated, answer) in later:
                check_legacy_session(bare, challenge, authenticated, answer, "S5")
            authenticated = 2 + len(later)
        refused = f"{authenticated} of its authenticated Allocates, each answered 508 for a reserved pair (its exit status {code})"
        if options:
            return f"the client retried the 438 with the renewed nonce at once; {refused}"
        return refused


def scenario_uclient_plain(client, server, turnserver, uclient):
    return scenario_uclient(server, uclient, "S4")


def scenario_uclient_expired(client, server, turnserver, uclient):
    return scenario_uclient(server, uclient, "S5", "--nonce-expires-after-first-challenge")


# The fields of what a run of coturn's client with -c showed, each a count
# added over the runs of one scenario.
SEEN = ("asked", "stale", "granted_after_stale", "later", "bound", "refused")


def check_granting_run(pairs, name):
    """One run of coturn's client with -c against our server, as the server
    saw it. Every allocation is a bare Allocate answered our 401, then a
    retry that names neither password attribute (RFC 8489, Section 9.2.5)
    and is answered 508 for a reserved pair, or granted, on an even port when
    one was asked for; a retry that met a 438 is sent again with the new
    nonce. A request the client sends on an allocation it was granted -- a
    Refresh, a CreatePermission, a ChannelBind -- carries a nonce this server
    issued and is answered under MESSAGE-INTEGRITY: the client took the
    signed success.

    What was seen: `asked`, what each authenticated Allocate asked for; the
    438s met, and those whose retry was granted; the Refresh and
    CreatePermission requests; the ChannelBinds bound, and those refused a
    400 for their number."""
    asked, challenges = [], []
    seen = dict.fromkeys(SEEN[1:], 0)
    index = 0
    while index < len(pairs):
        request, response = pairs[index]
        index += 1
        if request.method == stun.ALLOCATE and not request.has(stun.USERNAME):
            require(is_our_challenge(response, 401), f"{name}: our 401: {response}")
            challenges.append(response)
            require(index < len(pairs), f"{name}: no retry of {request}")
            retry, answer = pairs[index]
            index += 1
            require(is_legacy_retry(retry, response), f"{name}: coturn's retry: {retry}")
            met_stale = False
            if answer.cls == 3 and answer.error_code() == 438:
                renewed = answer
                require(
                    is_our_challenge(renewed, 438) and renewed.value(stun.NONCE) != response.value(stun.NONCE),
                    f"{name}: our 438: {renewed}",
                )
                challenges.append(renewed)
                require(index < len(pairs), f"{name}: no retry after the 438")
                retry, answer = pairs[index]
                index += 1
                require(is_legacy_retry(retry, renewed), f"{name}: coturn's retry after the 438: {retry}")
                met_stale = True
                seen["stale"] += 1
            granted = is_granted(retry, answer)
            require(granted or is_refused_reservation(retry, answer), f"{name}: our answer to a {port_asked(retry)} port: {answer}")
            asked.append(port_asked(retry))
            seen["granted_after_stale"] += met_stale and granted
            continue
        # Anything else is sent on an allocation: with a nonce this server
        # issued in this run, whichever allocation it was.
        challenge = next((c for c in challenges if c.value(stun.NONCE) == request.value(stun.NONCE)), None)
        require(challenge is not None, f"{name}: a request carrying no nonce of this server: {request}")
        if request.method == stun.CHANNEL_BIND:
            require(is_bound_as_asked(request, response, challenge), f"{name}: our answer to channel {request.channel_number()}: {response}")
            seen["bound" if response.cls == 2 else "refused"] += 1
        else:
            require(
                is_legacy_retry(request, challenge) and response.cls == 2 and signed_with(response, stun.MESSAGE_INTEGRITY),
                f"{name}: {request}, answered {response}",
            )
            seen["later"] += 1
    require(asked, f"{name}: no allocation attempted")
    seen["asked"] = asked
    return seen


def scenario_uclient_even(server, uclient, name, *options):
    """coturn's client with -c, run again until a few of its Allocates asked
    for an even port: the coin is the client's, so a run may ask for none.
    Each run has a server of its own, which is what makes the first nonce
    expire in every run of S7."""
    seen = dict.fromkeys(SEEN[1:], 0)
    seen["asked"], codes = [], []
    runs = 0
    started = time.monotonic()

    def enough():
        return (
            seen["asked"].count("even") >= EVEN_PORT_ASKED_AT_LEAST
            or len(seen["asked"]) >= EVEN_PORT_ALLOCATES_AT_MOST
            or runs >= EVEN_PORT_RUNS_AT_MOST
            or time.monotonic() - started >= EVEN_PORT_SECONDS_AT_MOST
        )

    while not enough():
        with OurServer(server, *options) as ours:
            codes.append(run_uclient(uclient, ours.turn, *UCLIENT_EVEN_PORT))
            # Read while the server's directory still exists.
            one = check_granting_run(exchanges(ours.log, "turn", "RECV"), name)
        for field in SEEN[1:]:
            seen[field] += one[field]
        seen["asked"] += one["asked"]
        runs += 1
    asked_even = seen["asked"].count("even")
    require(
        asked_even >= EVEN_PORT_ASKED_AT_LEAST,
        f"{name}: {asked_even} of {len(seen['asked'])} Allocates asked for an even port in {runs} runs "
        f"and {time.monotonic() - started:.1f} s, {EVEN_PORT_ASKED_AT_LEAST} wanted",
    )
    seen["line"] = (
        f"{runs} run{'' if runs == 1 else 's'}: {asked_even} Allocates asked for an even port and "
        f"{seen['asked'].count('any')} for any port, each granted, on an even port when one was asked for; "
        f"{seen['later']} Refresh and CreatePermission requests; ChannelBind: {seen['bound']} bound and "
        f"{seen['refused']} answered 400 for a number outside 0x4000-0x4FFF; the client ended "
        f"{codes.count(0)} of {runs} times with the status 0"
    )
    return seen


def scenario_uclient_even_plain(client, server, turnserver, uclient):
    seen = scenario_uclient_even(server, uclient, "S6")
    require(seen["stale"] == 0, f"S6: {seen['stale']} requests met a 438 on a server whose nonces live an hour")
    return seen["line"]


def scenario_uclient_even_expired(client, server, turnserver, uclient):
    seen = scenario_uclient_even(server, uclient, "S7", "--nonce-expires-after-first-challenge")
    require(seen["stale"] >= 1, "S7: no request met a 438")
    require(seen["granted_after_stale"] >= 1, "S7: no retry after a 438 was granted")
    return f"{seen['granted_after_stale']} of {seen['stale']} retries after a 438 were granted; " + seen["line"]


# ---- the scripted peer of the password algorithms -----------------------------------------
#
# What a foreign server is made with says how it behaves
# (interop_auth/rfc8489_peer.py): the list its challenges carry, a 438 before
# it serves any request, or a signature made with another password's key.

# The one user, as the peer takes it.
WHO = dict(username=USER.encode(), realm=REALM.encode(), password=b"secret")
BOTH = [stun.SHA256, stun.MD5]
# auth_client's option that has a transaction give up in under a second.
QUICK = ["--retransmit-quickly"]


def is_bare(request, method):
    """A first request (RFC 8489, Section 9.2.3.1): `method`, and none of the
    eight attributes the section has it omit."""
    return request.cls == 0 and request.method == method and not any(
        request.has(kind)
        for kind in (
            stun.USERNAME,
            stun.USERHASH,
            stun.MESSAGE_INTEGRITY,
            stun.MESSAGE_INTEGRITY_SHA256,
            stun.REALM,
            stun.NONCE,
            stun.PASSWORD_ALGORITHMS,
            stun.PASSWORD_ALGORITHM,
        )
    )


def negotiated_as(request, challenge, algorithm):
    """A request as a client that negotiated answers a challenge that listed
    password algorithms (Section 9.2.5), naming `algorithm`: the list as it
    came, and MESSAGE-INTEGRITY-SHA256 alone."""
    return (
        request.cls == 0
        and request.text(stun.USERNAME) == USER
        and request.value(stun.REALM) == challenge.value(stun.REALM)
        and request.value(stun.NONCE) == challenge.value(stun.NONCE)
        and request.value(stun.PASSWORD_ALGORITHMS) == challenge.value(stun.PASSWORD_ALGORITHMS)
        and request.password_algorithm() == algorithm
        and request.has(stun.MESSAGE_INTEGRITY_SHA256)
        and not request.has(stun.MESSAGE_INTEGRITY)
    )


def is_foreign_offer(answer, algorithms):
    """A 401 of the foreign server, read back off the wire as this library's
    client saw it (Section 9.2.4): ERROR-CODE, REALM, a NONCE whose cookie
    announces Password algorithms (Section 9.2), PASSWORD-ALGORITHMS naming
    `algorithms` in their order -- or no list, for a server made to announce
    and list nothing -- and nothing signed, as the section says it SHOULD NOT
    be."""
    listed = None if algorithms is None else [(algorithm, b"") for algorithm in algorithms]
    return (
        answer.cls == 3
        and answer.error_code() == 401
        and answer.text(stun.REALM) == REALM
        and answer.nonce_announces_password_algorithms()
        and answer.password_algorithms() == listed
        and not answer.has(stun.MESSAGE_INTEGRITY)
        and not answer.has(stun.MESSAGE_INTEGRITY_SHA256)
    )


def is_foreign_stale(answer, old):
    """A 438 of the foreign server (Section 9.2.4, the last bullet): a NONCE
    other than `old`, REALM, PASSWORD-ALGORITHMS, and nothing signed."""
    return (
        answer.cls == 3
        and answer.error_code() == 438
        and answer.value(stun.NONCE) is not None
        and answer.value(stun.NONCE) != old
        and answer.text(stun.REALM) == REALM
        and answer.password_algorithms() == [(stun.SHA256, b""), (stun.MD5, b"")]
        and not answer.has(stun.MESSAGE_INTEGRITY)
        and not answer.has(stun.MESSAGE_INTEGRITY_SHA256)
    )


def against_foreign(client, kind, *options, **behaviour):
    """This library's client of `kind` against a foreign server made with
    `behaviour`: what the client wrote, what the server made of each request
    that reached it, and the server's own log. The server's is read once the
    client has ended, so that nothing is still on the wire."""
    with peer.ForeignServer(**WHO, **behaviour) as foreign:
        log = run_client(client, [kind, str(foreign.port), *options])
        seen, lines = foreign.exchanges, Log("\n".join(foreign.lines))
    written.append((f"the foreign server {behaviour}", lines.text))
    return log, seen, lines


def read_requests(seen, name):
    """The requests of a foreign server's exchanges, each of which must have
    been one it could read."""
    for exchange in seen:
        require(exchange.request is not None, f"{name}: a request the foreign server could not read: {exchange.found}")
    return [exchange.request for exchange in seen]


def first_method(kind):
    """The method an auth_client of `kind` asks with first, and the socket of
    auth_server that answers it."""
    return (stun.BINDING, "stun") if kind == "binding" else (stun.ALLOCATE, "turn")


def negotiated_binding(client, name, algorithm, algorithms):
    """Our Binding client against a foreign server that lists `algorithms`:
    the challenge is the offer, the retry names `algorithm` and the server
    verifies it with its own HMAC, and the client accepts the server's signed
    success."""
    log, seen, lines = against_foreign(client, "binding", algorithms=algorithms)
    require(log.result.startswith("RESULT ok binding"), f"{name}: the Binding client: {log.result!r}")
    require(len(seen) == 2, f"{name}: {len(seen)} requests reached the foreign server, two wanted")
    bare, retry = read_requests(seen, name)
    require(is_bare(bare, stun.BINDING), f"{name}: the first request: {bare}")
    require(is_foreign_offer(seen[0].answer, algorithms), f"{name}: the foreign server's challenge, as it went: {seen[0].answer}")
    require(negotiated_as(retry, seen[0].answer, algorithm), f"{name}: the retry: {retry}")
    served = seen[1]
    require(
        served.refusal is None and served.verified == stun.MESSAGE_INTEGRITY_SHA256 and served.algorithm == algorithm,
        f"{name}: what the foreign server made of the retry: {served.found}",
    )
    require(
        served.answer.cls == 2 and signed_with(served.answer, stun.MESSAGE_INTEGRITY_SHA256)
        and served.answer.has(stun.XOR_MAPPED_ADDRESS),
        f"{name}: the answer, as it went: {served.answer}",
    )
    require(same_wire(log, "client", lines, "peer"), f"{name}: the two ends did not write the same bytes")
    return served.found


def scenario_peer_sha256(client, server, turnserver, uclient):
    return negotiated_binding(client, "P1", stun.SHA256, BOTH)


def scenario_peer_turn(client, server, turnserver, uclient):
    log, seen, lines = against_foreign(client, "turn", algorithms=BOTH)
    require(log.result == "RESULT ok turn", f"P2: the TURN client: {log.result!r}")
    require(log.kinds() == TURNS, f"P2: the TURN client's events: {log.kinds()}")
    requests = read_requests(seen, "P2")
    require(
        [request.method_name for request in requests] == ["Allocate", "Allocate", "CreatePermission", "Refresh", "Refresh"],
        f"P2: the requests: {[request.method_name for request in requests]}",
    )
    require(
        is_bare(requests[0], stun.ALLOCATE) and is_foreign_offer(seen[0].answer, BOTH),
        f"P2: the first Allocate and the challenge: {requests[0]} {seen[0].answer}",
    )
    for request, served in zip(requests[1:], seen[1:], strict=True):
        require(negotiated_as(request, seen[0].answer, stun.SHA256), f"P2: the request: {request}")
        require(
            served.refusal is None and served.verified == stun.MESSAGE_INTEGRITY_SHA256 and served.answer.cls == 2,
            f"P2: what the foreign server made of it: {served.found} {served.answer}",
        )
    require(same_wire(log, "client", lines, "peer"), "P2: the two ends did not write the same bytes")
    return f"{len(seen) - 1} requests after the challenge, each verified by the foreign server's own HMAC"


def scenario_peer_md5_first(client, server, turnserver, uclient):
    return negotiated_binding(client, "P3", stun.MD5, [stun.MD5, stun.SHA256])


def scenario_peer_unknown_first(client, server, turnserver, uclient):
    return negotiated_binding(client, "P4", stun.SHA256, [peer.UNASSIGNED, *BOTH])


def stale_once(client, kind, name, lists):
    """A foreign server that answers the first authenticated request of
    auth_client's `kind` with a 438. With the list, the request is retried
    under the renewed nonce and the run goes on to its end; without it, the
    renewed nonce still announces password algorithms, and the client MUST
    NOT retry (Section 9.2.5)."""
    method, _ = first_method(kind)
    log, seen, lines = against_foreign(client, kind, algorithms=BOTH, stale=1, stale_lists=lists)
    # With the list: the bare request, the one answered 438, the retry, and
    # an allocation's three requests after it. Without: the first two.
    wanted = (6 if kind == "turn" else 3) if lists else 2
    require(len(seen) == wanted, f"{name}: {len(seen)} requests reached the foreign server, {wanted} wanted")
    requests = read_requests(seen, name)
    require(is_bare(requests[0], method), f"{name}: the first request: {requests[0]}")
    require(
        is_foreign_offer(seen[0].answer, BOTH)
        and negotiated_as(requests[1], seen[0].answer, stun.SHA256)
        and seen[1].verified == stun.MESSAGE_INTEGRITY_SHA256,
        f"{name}: the first authenticated request: {requests[1]}; {seen[1].found}",
    )
    stale = seen[1].answer
    if lists:
        require(is_foreign_stale(stale, seen[0].answer.value(stun.NONCE)), f"{name}: the 438, as it went: {stale}")
        for request, served in zip(requests[2:], seen[2:], strict=True):
            require(negotiated_as(request, stale, stun.SHA256), f"{name}: a request after the 438: {request}")
            require(
                served.refusal is None and served.verified == stun.MESSAGE_INTEGRITY_SHA256 and served.answer.cls == 2,
                f"{name}: what the foreign server made of it: {served.found} {served.answer}",
            )
        require(
            log.result.startswith(f"RESULT ok {kind}") and (log.kinds() == TURNS if kind == "turn" else log.kinds() == []),
            f"{name}: the client: {log.result!r} {log.events}",
        )
        seen_ok = "the 438 carried a new NONCE, the REALM and the list; every request after it carried them back and was verified"
    else:
        require(
            stale.cls == 3 and stale.error_code() == 438 and stale.nonce_announces_password_algorithms()
            and stale.password_algorithms() is None,
            f"{name}: the 438, as it went: {stale}",
        )
        require(
            log.result.startswith(f"RESULT fail {kind}") and [event.split()[1:3] for event in log.events] == [["Error", "code=438"]],
            f"{name}: the client: {log.result!r} {log.events}",
        )
        seen_ok = "the 438's nonce announces password algorithms and no list came; the client did not retry"
    require(same_wire(log, "client", lines, "peer"), f"{name}: the two ends did not write the same bytes")
    return seen_ok


def scenario_peer_stale(client, server, turnserver, uclient):
    return "Binding: " + stale_once(client, "binding", "P5", True) + "; TURN: " + stale_once(client, "turn", "P5", True)


def scenario_peer_stale_without_list(client, server, turnserver, uclient):
    return "Binding: " + stale_once(client, "binding", "P6", False) + "; TURN: " + stale_once(client, "turn", "P6", False)


def not_retried(client, kind, name, algorithms):
    """A 401 this client MUST NOT retry (Section 9.2.5): one request reaches
    the foreign server, and the client ends with the challenge's code."""
    method, _ = first_method(kind)
    log, seen, lines = against_foreign(client, kind, algorithms=algorithms)
    require(len(seen) == 1, f"{name}: {len(seen)} requests reached the foreign server, one wanted")
    (bare,) = read_requests(seen, name)
    require(is_bare(bare, method), f"{name}: the request: {bare}")
    require(is_foreign_offer(seen[0].answer, algorithms), f"{name}: the challenge, as it went: {seen[0].answer}")
    require(
        log.result.startswith(f"RESULT fail {kind}") and [event.split()[1:3] for event in log.events] == [["Error", "code=401"]],
        f"{name}: the client: {log.result!r} {log.events}",
    )
    require(same_wire(log, "client", lines, "peer"), f"{name}: the two ends did not write the same bytes")
    return "one request, answered 401, and no retry"


def scenario_peer_bid_down(client, server, turnserver, uclient):
    return "Binding: " + not_retried(client, "binding", "P7", None) + "; TURN: " + not_retried(client, "turn", "P7", None)


def scenario_peer_nothing_supported(client, server, turnserver, uclient):
    only = [peer.UNASSIGNED]
    return "Binding: " + not_retried(client, "binding", "P8", only) + "; TURN: " + not_retried(client, "turn", "P8", only)


def forged_success(client, kind, name):
    """A foreign server made to sign with another password's key. Every
    request of the transaction verifies, and every answer is a success that
    no holder of the password can verify: the client discards each, goes on
    retransmitting, and ends reporting the violation (Section 9.2.5)."""
    method, _ = first_method(kind)
    log, seen, lines = against_foreign(client, kind, *QUICK, forge=True)
    require(len(seen) == 5, f"{name}: {len(seen)} requests reached the foreign server, one bare and four of one transaction wanted")
    requests = read_requests(seen, name)
    require(
        is_bare(requests[0], method) and len({request.txn for request in requests[1:]}) == 1,
        f"{name}: the requests: {[request.method_name for request in requests]}",
    )
    for served in seen[1:]:
        require(
            served.refusal is None and served.verified == stun.MESSAGE_INTEGRITY_SHA256 and served.answer.cls == 2
            and peer.verified_by(served.response, served.key) is None,
            f"{name}: a request the server verified, answered with: {served.found} {served.answer}",
        )
    report = "Timeout code=0 detail=response integrity violated" if kind == "binding" else "Error code=0 detail=response integrity violated"
    require(
        log.result.startswith(f"RESULT fail {kind}") and [event.split(" ", 1)[1] for event in log.events] == [report],
        f"{name}: the client: {log.result!r} {log.events}",
    )
    require(same_wire(log, "client", lines, "peer"), f"{name}: the two ends did not write the same bytes")
    detail = report.split("detail=")[1]
    return f"four of its requests answered and none accepted; it reported {detail!r}"


def scenario_peer_forged(client, server, turnserver, uclient):
    return "Binding: " + forged_success(client, "binding", "P9") + "; TURN: " + forged_success(client, "turn", "P9")


def success_without_mapped(client, name):
    """A foreign server made to leave XOR-MAPPED-ADDRESS out of its Allocate
    success, which RFC 8656, Section 7.2 has the response carry. Until the
    peer carried the attribute, this was the success of every scenario
    against it and this library's client took it for an allocation. Now the
    success verifies, the client fails the Allocate on it, naming the
    attribute, and writes nothing after it."""
    log, seen, lines = against_foreign(client, "turn", algorithms=BOTH, no_mapped=True)
    require(len(seen) == 2, f"{name}: {len(seen)} requests reached the foreign server, the bare Allocate and the signed one wanted")
    bare, retry = read_requests(seen, name)
    require(
        is_bare(bare, stun.ALLOCATE) and is_foreign_offer(seen[0].answer, BOTH)
        and negotiated_as(retry, seen[0].answer, stun.SHA256),
        f"{name}: the requests: {bare} {retry}",
    )
    served = seen[1]
    require(
        served.refusal is None and served.verified == stun.MESSAGE_INTEGRITY_SHA256
        and served.answer.cls == 2 and signed_with(served.answer, stun.MESSAGE_INTEGRITY_SHA256)
        and served.answer.has(stun.XOR_RELAYED_ADDRESS) and served.answer.has(stun.LIFETIME)
        and not served.answer.has(stun.XOR_MAPPED_ADDRESS),
        f"{name}: the success, as it went: {served.answer}",
    )
    require(
        [message.txn for message in log.of("SEND", "client")] == [bare.txn, retry.txn],
        f"{name}: what the client wrote: {log.of('SEND', 'client')}",
    )
    require(
        log.result == "RESULT fail turn: Error for Allocate"
        and [event.split(" ", 1)[1] for event in log.events] == ["Error code=0 detail=Allocate success without XOR-MAPPED-ADDRESS"],
        f"{name}: the client: {log.result!r} {log.events}",
    )
    require(same_wire(log, "client", lines, "peer"), f"{name}: the two ends did not write the same bytes")
    return "a signed Allocate success without XOR-MAPPED-ADDRESS: the client failed the Allocate on it, naming the attribute, and wrote nothing after it"


def scenario_peer_success_without_mapped(client, server, turnserver, uclient):
    return success_without_mapped(client, "P13")


def our_offer(server, name, kind):
    """A foreign client answering this server's challenge, with a Binding or
    with an allocation: the challenge is this library's, the retry is the
    peer's own writing, and every answer this server gives verifies under the
    peer's own HMAC. The attempts it made."""
    _, served_on = first_method(kind)
    with OurServer(server) as ours:
        with peer.ForeignClient(getattr(ours, served_on), **WHO) as foreign:
            attempts = foreign.binding() if kind == "binding" else foreign.allocate(foreign.local)
            challenge, lines = foreign.challenge, Log("\n".join(foreign.lines))
            ours_log = ours.log
    require(is_our_challenge(challenge, 401), f"{name}: our challenge, as the foreign client read it: {challenge}")
    for attempt in attempts:
        request = stun.read(attempt.data)
        require(negotiated_as(request, challenge, stun.SHA256), f"{name}: the foreign client's request: {request}")
        require(
            attempt.message.cls == 2 and attempt.message.method == request.method and attempt.verified == stun.MESSAGE_INTEGRITY_SHA256,
            f"{name}: our answer, as the foreign client's own HMAC read it: {attempt.message}",
        )
    require(same_wire(lines, "peer", ours_log, served_on), f"{name}: the two ends did not write the same bytes")
    return attempts


def scenario_offer_binding(client, server, turnserver, uclient):
    attempts = our_offer(server, "P10", "binding")
    require(attempts[0].message.has(stun.XOR_MAPPED_ADDRESS), f"P10: our Binding success: {attempts[0].message}")
    return "the foreign client verified this server's MESSAGE-INTEGRITY-SHA256 with its own HMAC"


def scenario_offer_turn(client, server, turnserver, uclient):
    attempts = our_offer(server, "P11", "turn")
    require(
        [attempt.message.method_name for attempt in attempts] == ["Allocate", "CreatePermission", "Refresh"]
        and attempts[0].message.has(stun.XOR_RELAYED_ADDRESS)
        and attempts[0].message.has(stun.LIFETIME)
        and attempts[0].message.has(stun.XOR_MAPPED_ADDRESS)
        and attempts[2].message.value(stun.LIFETIME) == bytes(4),
        f"P11: our answers: {'; '.join(str(attempt.message) for attempt in attempts)}",
    )
    return "Allocate, CreatePermission and a Refresh that deletes, each answer verified by the foreign client's own HMAC; the Allocate success with what RFC 8656, Section 7.2 has it carry"


def scenario_refusals(client, server, turnserver, uclient):
    """The foreign client sending, on purpose, what Section 9.2.4 has a
    server refuse, to this library's two servers."""
    seen = []
    with OurServer(server) as ours:
        for kind in ("binding", "turn"):
            _, served_on = first_method(kind)
            for fault, code in (("list", 400), ("algorithm", 400), ("signature", 401)):
                name = f"P12: a {kind} whose {fault} is wrong"
                with peer.ForeignClient(getattr(ours, served_on), **WHO, fault=fault) as foreign:
                    attempts = foreign.binding() if kind == "binding" else foreign.allocate(foreign.local)
                    challenge, answer, verified = foreign.challenge, attempts[0].message, attempts[0].verified
                require(is_our_challenge(challenge, 401), f"{name}: our challenge, as the foreign client read it: {challenge}")
                require(len(attempts) == 1 and answer.cls == 3 and answer.error_code() == code, f"{name}: our answer: {answer}")
                if code == 401:
                    require(
                        answer.text(stun.REALM) == REALM
                        and answer.value(stun.NONCE) is not None
                        and answer.value(stun.NONCE) != challenge.value(stun.NONCE)
                        and [algorithm for algorithm, _ in answer.password_algorithms() or []] == BOTH
                        and not answer.has(stun.MESSAGE_INTEGRITY)
                        and not answer.has(stun.MESSAGE_INTEGRITY_SHA256),
                        f"{name}: our 401, which SHOULD carry no integrity attribute: {answer}",
                    )
                else:
                    # A 400 may carry an integrity attribute or not (Section
                    # 14.8); carrying one, it has to be one the peer verifies.
                    carrying = answer.has(stun.MESSAGE_INTEGRITY_SHA256) or answer.has(stun.MESSAGE_INTEGRITY)
                    require(not carrying or verified is not None, f"{name}: our 400, as the foreign client's own HMAC read it: {answer}")
                seen.append(f"{kind} {fault} {code}" + (", signed" if verified else ""))
    return "; ".join(seen)


# ---- this library's client asks for an even relayed port (RFC 8656, Section 7.1) ----


def even_run(pairs, name, asked, challenge_test, retry_test):
    """One `auth_client even` run as a socket saw it, as (request, response)
    pairs: a bare Allocate and the retry that answers its challenge, each
    asking of the relayed port what `asked` says (port_asked). The challenge
    is as `challenge_test` reads it, the retry as `retry_test` does. Returns
    the bare request, the retry and the retry's answer."""
    require(len(pairs) == 2, f"{name}: {len(pairs)} requests, an Allocate and its retry wanted")
    (bare, challenge), (retry, answer) = pairs
    require(
        bare.cls == 0 and bare.method == stun.ALLOCATE and not bare.has(stun.USERNAME) and port_asked(bare) == asked,
        f"{name}: the first request: {bare}",
    )
    require(challenge_test(challenge), f"{name}: the challenge: {challenge}")
    require(retry_test(retry, challenge) and port_asked(retry) == asked, f"{name}: the retry: {retry}")
    return bare, retry, answer


def is_refused_508(response, attribute):
    """A 508 (RFC 8656, Section 7.2: step 8, a reserved pair the server cannot
    give; step 5, a token it does not know), signed with `attribute` and with
    no other."""
    return response.cls == 3 and response.error_code() == 508 and signed_with(response, attribute)


def client_events(log, name):
    """The one event of a client run that allocated: Allocated, and no other."""
    require(log.result.startswith("RESULT "), f"{name}: the client: {log.result!r}")
    require(log.kinds() == ["Allocated"], f"{name}: the client's events: {log.kinds()}")


def reported_even(log, name, relayed, token=None):
    """The RESULT line of a client run names the relayed address its success
    carried, and the token when there was one: what the client reports is
    what the wire says."""
    wanted = f"RESULT ok even {relayed[0]}:{relayed[1]}" + ("" if token is None else f" token {token.hex()}")
    require(log.result == wanted, f"{name}: the client wrote {log.result!r}, the wire says {wanted!r}")


def scenario_client_even(client, server, turnserver, uclient):
    """S8: this library's client asks coturn for an even relayed port and is
    given one: the request carries EVEN-PORT with R = 0 before and after the
    challenge, the success is signed with MESSAGE-INTEGRITY, its
    XOR-RELAYED-ADDRESS is on an even port, and it carries no token."""
    with Coturn(turnserver) as coturn:
        log = run_client(client, ["even", str(coturn.port)])
        client_events(log, "S8")
        _, retry, answer = even_run(exchanges(log, "client", "SEND"), "S8", "even", is_coturn_challenge, is_legacy_retry)
        require(is_granted(retry, answer), f"S8: coturn's answer: {answer}")
        reported_even(log, "S8", answer.address(stun.XOR_RELAYED_ADDRESS))
        return f"relayed {answer.address(stun.XOR_RELAYED_ADDRESS)[1]}"


def scenario_client_reserved(client, server, turnserver, uclient):
    """S9: the same with the R bit, then with the token the success brought.
    coturn answers the reserved pair with an even port and a RESERVATION-TOKEN
    of eight bytes, and an Allocate from another socket carrying that token,
    and no EVEN-PORT or REQUESTED-ADDRESS-FAMILY (Section 7.1), with the port
    one above it (Section 7.2)."""
    with Coturn(turnserver) as coturn:
        first = run_client(client, ["even", str(coturn.port), "--reserve-pair"])
        client_events(first, "S9")
        _, retry, answer = even_run(
            exchanges(first, "client", "SEND"), "S9", "reserved", is_coturn_challenge, is_legacy_retry
        )
        token = answer.value(stun.RESERVATION_TOKEN)
        relayed = answer.address(stun.XOR_RELAYED_ADDRESS)
        require(
            answer.cls == 2
            and signed_with(answer, stun.MESSAGE_INTEGRITY)
            and relayed is not None
            and relayed[1] % 2 == 0
            and token is not None
            and len(token) == 8,
            f"S9: coturn's answer to a reserved pair: {answer}",
        )
        reported_even(first, "S9", relayed, token)
        second = run_client(client, ["even", str(coturn.port), "--token", token.hex()])
        client_events(second, "S9, by the token")
        bare, retry, answer = even_run(
            exchanges(second, "client", "SEND"), "S9, by the token", "any", is_coturn_challenge, is_legacy_retry
        )
        for request in (bare, retry):
            require(
                request.value(stun.RESERVATION_TOKEN) == token and not request.has(stun.REQUESTED_ADDRESS_FAMILY),
                f"S9, by the token: the request: {request}",
            )
        require(
            answer.cls == 2
            and signed_with(answer, stun.MESSAGE_INTEGRITY)
            and answer.address(stun.XOR_RELAYED_ADDRESS) == (relayed[0], relayed[1] + 1)
            and not answer.has(stun.RESERVATION_TOKEN),
            f"S9, by the token: coturn's answer: {answer}",
        )
        reported_even(second, "S9, by the token", (relayed[0], relayed[1] + 1))
        return f"relayed {relayed[1]} with a token, then {relayed[1] + 1} by it"


def our_challenge(message):
    return is_our_challenge(message, 401)


def scenario_client_even_ours(client, server, turnserver, uclient):
    """S10: the same client asks this server for an even port: the retry is
    negotiated and signed with MESSAGE-INTEGRITY-SHA256, the answer likewise,
    on an even port and with no token; both ends wrote the same bytes."""
    with OurServer(server) as ours:
        log = run_client(client, ["even", str(ours.turn)])
        client_events(log, "S10")
        _, _, answer = even_run(exchanges(ours.log, "turn", "RECV"), "S10", "even", our_challenge, is_negotiated_retry)
        relayed = answer.address(stun.XOR_RELAYED_ADDRESS)
        require(
            answer.cls == 2
            and signed_with(answer, stun.MESSAGE_INTEGRITY_SHA256)
            and relayed is not None
            and relayed[1] % 2 == 0
            and not answer.has(stun.RESERVATION_TOKEN),
            f"S10: our answer: {answer}",
        )
        reported_even(log, "S10", relayed)
        require(same_wire(log, "client", ours.log, "turn"), "S10: the two ends did not write the same bytes")
        return f"relayed {relayed[1]}"


def scenario_client_refused(client, server, turnserver, uclient):
    """S11: this server provisions no reserved pair (docs/conformance.md): the
    R bit and a RESERVATION-TOKEN are each answered 508 under
    MESSAGE-INTEGRITY-SHA256, and the client reports the error and ends."""
    with OurServer(server) as ours:
        reserved = run_client(client, ["even", str(ours.turn), "--reserve-pair"])
        require(reserved.result.startswith("RESULT fail even: Error"), f"S11: the client: {reserved.result!r}")
        require(any(event.startswith("turn Error code=508") for event in reserved.events), f"S11: its events: {reserved.events}")
        _, retry, answer = even_run(
            exchanges(ours.log, "turn", "RECV"), "S11", "reserved", our_challenge, is_negotiated_retry
        )
        require(is_refused_508(answer, stun.MESSAGE_INTEGRITY_SHA256), f"S11: our answer to the R bit: {answer}")
        token = bytes(range(8))
        by_token = run_client(client, ["even", str(ours.turn), "--token", token.hex()])
        require(by_token.result.startswith("RESULT fail even: Error"), f"S11, by the token: the client: {by_token.result!r}")
        pairs = exchanges(ours.log, "turn", "RECV")
        require(len(pairs) == 4, f"S11, by the token: {len(pairs)} requests reached the server, four wanted")
        bare, retry, answer = even_run(pairs[2:], "S11, by the token", "any", our_challenge, is_negotiated_retry)
        for request in (bare, retry):
            require(
                request.value(stun.RESERVATION_TOKEN) == token and not request.has(stun.REQUESTED_ADDRESS_FAMILY),
                f"S11, by the token: the request: {request}",
            )
        require(is_refused_508(answer, stun.MESSAGE_INTEGRITY_SHA256), f"S11, by the token: our answer: {answer}")
        return "the R bit and a token each 508"


# ---- this server's relay sockets, and the ports they are kept off (RFC 8656, Section 7.2) ----

# The end of the line auth_server writes for a try its bind was refused by the
# port being taken: the error named by its value, in the server's own words,
# the same on every system.
TAKEN = " tried: not bound (address in use)"


def relay_tries(log):
    """The ports auth_server says it tried to bind a relay to by name and could
    not, in order: one RELAY line per try, saying the bind was refused because
    the port is taken. A try the server could not bind for any other reason is
    refused here, by the server's own line: the system's wording of an error is
    not read."""
    ports = []
    for line in log.lines:
        if not line.startswith("RELAY ") or " tried: not bound (" not in line:
            continue
        require(
            line.endswith(TAKEN),
            f"auth_server could not bind a relay to a port it tried by name, and not because the port is taken: {line}",
        )
        ports.append(int(line.split()[1]))
    return ports


def scenario_client_relay_taken(client, server, turnserver, uclient):
    """S12: this server keeps no relay on a port that is taken, by a listening
    socket or by another relay. No socket it opens shares a port with another:
    UdpSocket binds exclusively, so a bind to such a port is refused. Made to
    bind each relay to the TURN port, the STUN port and the port of the relay it
    holds before it binds a free one (--relay-tries=turn,stun,relay), each bind
    is refused and the server says so, in its own words: the error by its
    value, not by the system's; the first relay is on neither listening
    port, the second on neither and not on the first; and the TURN socket goes
    on answering after relays tried to bind to its port."""
    with OurServer(server, "--relay-tries=turn,stun,relay") as ours:
        listeners = (ours.turn, ours.stun)
        # The first relay: the client asks for an even port and holds it, as
        # it ends without a Delete.
        first = run_client(client, ["even", str(ours.turn)])
        client_events(first, "S12, the first relay")
        _, _, answer = even_run(
            exchanges(ours.log, "turn", "RECV"), "S12, the first relay", "even", our_challenge, is_negotiated_retry
        )
        relayed_first = answer.address(stun.XOR_RELAYED_ADDRESS)
        require(
            answer.cls == 2 and signed_with(answer, stun.MESSAGE_INTEGRITY_SHA256) and relayed_first is not None,
            f"S12, the first relay: our answer: {answer}",
        )
        require(
            relayed_first[1] not in listeners,
            f"S12, the first relay: relayed to {relayed_first[1]}, which is a listening port",
        )
        reported_even(first, "S12, the first relay", relayed_first)
        tried = relay_tries(ours.log)
        require(
            tried == [ours.turn, ours.stun],
            f"S12, the first relay: the server says it tried {tried}; the TURN port and the STUN port wanted, in that order",
        )

        # The second: an allocation the client goes on to use, on a relay that
        # first tried both listening ports and the first relay's.
        second = run_client(client, ["turn", str(ours.turn)])
        require(second.result == "RESULT ok turn", f"S12, the second relay: the client: {second.result!r}")
        require(second.kinds() == TURNS, f"S12, the second relay: the client's events: {second.kinds()}")
        pairs = exchanges(ours.log, "turn", "RECV")
        require(len(pairs) == 7, f"S12: {len(pairs)} requests reached the TURN socket, seven wanted")
        challenge = pairs[2][1]
        _, _, answer = even_run(pairs[2:4], "S12, the second relay", "any", our_challenge, is_negotiated_retry)
        relayed_second = answer.address(stun.XOR_RELAYED_ADDRESS)
        require(
            answer.cls == 2 and signed_with(answer, stun.MESSAGE_INTEGRITY_SHA256) and relayed_second is not None,
            f"S12, the second relay: our answer: {answer}",
        )
        for request, response in pairs[4:]:
            require(
                is_negotiated_retry(request, challenge) and response.cls == 2 and signed_with(response, stun.MESSAGE_INTEGRITY_SHA256),
                f"S12, the second relay: {request.method_name} was answered: {response}",
            )
        require(
            relayed_second[1] not in listeners and relayed_second != relayed_first,
            f"S12, the second relay: relayed to {relayed_second}, a listening port or the first relay's",
        )
        # Both relays' tries, in order: the log is the server's whole run.
        tried = relay_tries(ours.log)
        require(
            tried == [ours.turn, ours.stun, ours.turn, ours.stun, relayed_first[1]],
            f"S12, the second relay: the server says it tried {tried}; both listening ports and the first relay's wanted, after the first relay's two",
        )
        return f"relayed {relayed_first[1]}, then {relayed_second[1]}; tried {', '.join(str(port) for port in tried[2:])} and kept none"


SCENARIOS = [
    ("0 this client and this server", scenario_ours),
    ("S1 coturn as a STUN server", scenario_stun),
    ("S2 coturn as a TURN server", scenario_turn),
    ("S3 coturn, a nonce gone stale", scenario_stale),
    ("S4 coturn's client, our server", scenario_uclient_plain),
    ("S5 the same, the nonce expired", scenario_uclient_expired),
    ("S6 the same with -c, an even port", scenario_uclient_even_plain),
    ("S7 the same, the nonce expired", scenario_uclient_even_expired),
    ("S8 coturn, our client asks for an even port", scenario_client_even),
    ("S9 coturn, our client asks for a reserved pair then for the port it reserved", scenario_client_reserved),
    ("S10 our server, our client asks for an even port", scenario_client_even_ours),
    ("S11 the same, a reserved pair and a token: 508", scenario_client_refused),
    ("S12 the same, a relay that draws a port already taken", scenario_client_relay_taken),
    ("P1 a foreign server lists SHA-256 first", scenario_peer_sha256),
    ("P2 the same, our TURN client", scenario_peer_turn),
    ("P3 a foreign server lists MD5 first", scenario_peer_md5_first),
    ("P4 a foreign server lists one nobody here knows", scenario_peer_unknown_first),
    ("P5 a 438 under SHA-256", scenario_peer_stale),
    ("P6 a 438 without the list", scenario_peer_stale_without_list),
    ("P7 a bid-down challenge", scenario_peer_bid_down),
    ("P8 a list with nothing a key can be derived under", scenario_peer_nothing_supported),
    ("P9 a forged success", scenario_peer_forged),
    ("P10 our server's offer", scenario_offer_binding),
    ("P11 the same, an allocation", scenario_offer_turn),
    ("P12 what our server refuses", scenario_refusals),
    ("P13 an Allocate success without XOR-MAPPED-ADDRESS", scenario_peer_success_without_mapped),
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
    claims = peer.check()
    require(claims >= PEER_CLAIMS_AT_LEAST, f"the peer's check() found {claims} claims, {PEER_CLAIMS_AT_LEAST} wanted")
    print(f"coturn-auth: the peer held {claims} claims")

    failed = 0
    for label, scenario in SCENARIOS:
        written.clear()
        started = time.monotonic()
        try:
            seen = scenario(client, server, turnserver, uclient)
            print(f"coturn-auth: {label}: ok ({seen})")
        except (Failure, stun.WireError, peer.PeerError, subprocess.TimeoutExpired) as error:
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
