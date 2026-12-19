#!/usr/bin/env python3
"""A peer for the password algorithms of RFC 8489, Section 9.2: a server and
a client that sign with their own writer and verify with their own HMAC. No
third-party implementation of these additions was found (coturn, STUNTMAN,
pion/stun and webrtc-rs/stun have none), so the interoperability driver
(tests/run_coturn_auth.py) holds this library's requests to this peer's HMAC
and this library's answers to this peer's verifier.

The peer is written from the RFC's text alone and never reads this library's
headers: Sections 5 and 14 for what it puts on the wire, Sections 9.2.2 and
18.5.1 for the keys, Section 9.2.4 for how a server answers a request and
Sections 9.2.3 and 9.2.5 for how a client answers a challenge. It reads the
wire with stun_wire.py, the driver's reader, and writes with the standard
library alone. Its independence is partial, and docs/conformance.md says so:
the code and the codec are its own, the reader of the RFC is the same one.

An instrument is checked before it is trusted. check() holds the writer and
the verifier to bytes nobody here chose -- the test vectors of RFC 5769
Sections 2.1, 2.2 and 2.4 and RFC 8489 Appendix B.1 -- and the server to the
two long-term requests among them, signed by nobody here. The driver runs it
first.

    python3 tests/interop_auth/rfc8489_peer.py
"""
import base64
import hashlib
import hmac
import os
import socket
import struct
import threading
import zlib

import stun_wire as wire

MI = wire.MESSAGE_INTEGRITY
MI_SHA256 = wire.MESSAGE_INTEGRITY_SHA256
PASSWORD_ALGORITHMS_BIT = wire.PASSWORD_ALGORITHMS_BIT
# RFC 8489, Section 18.5: 0x0003 upwards is unassigned.
UNASSIGNED = 0x0003
# RFC 8489, Section 14.7: the CRC is XOR'ed with this before it goes on the wire.
FINGERPRINT_XOR = 0x5354554E
# RFC 8489, Section 14.6: MESSAGE-INTEGRITY-SHA256 is never shorter than this.
SHA256_LEAST = 16
# How long a peer's socket waits for one datagram, in seconds.
ANSWER_TIMEOUT = 5.0
# RFC 8489, Section 14.8 lets the reason phrase be anything: these are the
# ones the section lists.
REASONS = {400: b"Bad Request", 401: b"Unauthorized", 438: b"Stale Nonce"}
INTEGRITY_NAMES = {MI: "MESSAGE-INTEGRITY", MI_SHA256: "MESSAGE-INTEGRITY-SHA256"}


class PeerError(Exception):
    """What a foreign client stopped on: the message says what it saw."""


# ---- the writer ----------------------------------------------------------------


def attribute(kind, value, pad=b"\0"):
    """One attribute (RFC 8489, Section 14): its type, the length of its value
    before the padding, the value, and the bytes that pad it to a 32-bit
    boundary. The padding is zero, as the section says it must be. RFC 5769,
    Section 2.1 shows a USERNAME that an older rule padded with spaces, and
    check() builds that one with them."""
    return struct.pack(">HH", kind, len(value)) + value + pad * (-len(value) % 4)


def message(type_, txn, attrs):
    """A message with no integrity in it: the header of Section 5, whose Length
    is that of the attributes, then the attributes."""
    body = b"".join(attribute(*entry) for entry in attrs)
    return struct.pack(">HHI", type_, len(body), wire.MAGIC) + txn + body


def signed(type_, txn, attrs, key, integrity=MI_SHA256, cut=None):
    """A message whose last attribute is its integrity (Sections 14.5 and
    14.6). The attribute goes in with a dummy value; the Length field of the
    header is made to point to its end; the HMAC is taken over the message up
    to and including the attribute before it; then the value is filled in.
    MESSAGE-INTEGRITY is an HMAC-SHA1 of 20 bytes and MESSAGE-INTEGRITY-SHA256
    an HMAC-SHA256 of 32, or of `cut`: Section 14.6 lets a usage truncate it
    to 16 at the least."""
    size = cut if cut is not None else (20 if integrity == MI else 32)
    before = message(type_, txn, attrs)
    # The type, then the Length pointing past the integrity attribute, then
    # the message from its magic cookie on.
    before = before[:2] + struct.pack(">H", len(before) + 4 + size - 20) + before[4:]
    digest = hmac.new(key, before, hashlib.sha1 if integrity == MI else hashlib.sha256).digest()[:size]
    return before + struct.pack(">HH", integrity, size) + digest


def with_fingerprint(datagram):
    """The message with a FINGERPRINT attribute after everything else (Section
    14.7): the CRC-32 of the message up to the attribute itself, counted with
    the Length field of the whole message, XOR'ed with 0x5354554e."""
    placed = datagram[:2] + struct.pack(">H", len(datagram) - 20 + 8) + datagram[4:]
    return placed + struct.pack(">HHI", wire.FINGERPRINT, 4, zlib.crc32(placed) ^ FINGERPRINT_XOR)


def error_value(code, reason):
    """The value of ERROR-CODE (Section 14.8): two reserved bytes, the class
    and the number of the code, then the reason phrase."""
    return struct.pack(">BBBB", 0, 0, code // 100, code % 100) + reason


def algorithms_value(entries):
    """The value of PASSWORD-ALGORITHMS (Section 14.11): for each algorithm,
    its number, the length of its parameters and the parameters, padded as an
    attribute is."""
    return b"".join(
        struct.pack(">HH", algorithm, len(parameters)) + parameters + b"\0" * (-len(parameters) % 4)
        for algorithm, parameters in entries
    )


def algorithm_value(algorithm):
    """The value of PASSWORD-ALGORITHM (Section 14.12), which has no
    parameters here."""
    return algorithms_value([(algorithm, b"")])


def nonce(features):
    """A NONCE value with the nonce cookie (Section 9.2): the nine characters,
    the base64 of 24 STUN Security Feature bits -- bit 0, Password algorithms,
    is the most significant bit of the first byte (Section 18.1) -- and
    sixteen of the server's own, different each time."""
    return wire.COOKIE + base64.b64encode(features.to_bytes(3, "big")) + os.urandom(8).hex().encode()


def password_key(username, realm, password, algorithm):
    """The long-term HMAC key under a password algorithm (Section 18.5.1, and
    Section 9.2.2 for MD5): the hash of the username, a colon, the realm, a
    colon and the password, all as UTF-8. ValueError for an algorithm no key
    is defined for."""
    text = username + b":" + realm + b":" + password
    if algorithm == wire.MD5:
        return hashlib.md5(text).digest()
    if algorithm == wire.SHA256:
        return hashlib.sha256(text).digest()
    raise ValueError(f"no key is defined for algorithm 0x{algorithm:04x}")


def userhash(username, realm):
    """USERHASH (Section 14.4): SHA-256 of the username, a colon and the
    realm."""
    return hashlib.sha256(username + b":" + realm).digest()


def xor_address(address, txn):
    """The value of an XOR-MAPPED-ADDRESS attribute (RFC 8489, Section 14.2),
    and so of XOR-PEER-ADDRESS and XOR-RELAYED-ADDRESS, which RFC 8656,
    Sections 18.3 and 18.5, encode the same way: the port XOR'ed with the most
    significant 16 bits of the magic cookie and the address XOR'ed with the
    cookie -- for IPv6, with the cookie and the transaction id."""
    ip, port = address
    family, mask = (1, wire.MAGIC.to_bytes(4, "big")) if len(ip) == 4 else (2, wire.MAGIC.to_bytes(4, "big") + txn)
    return struct.pack(">BBH", 0, family, port ^ (wire.MAGIC >> 16)) + bytes(
        a ^ b for a, b in zip(ip, mask, strict=True)
    )


def lifetime(seconds):
    """The value of LIFETIME (RFC 8656, Section 18.2): 32 bits, the number of
    seconds."""
    return struct.pack(">I", seconds)


def requested_transport():
    """The value of REQUESTED-TRANSPORT (RFC 8656, Section 18.8): the protocol,
    17 for UDP, then three bytes of RFFU, zero."""
    return struct.pack(">B", 17) + bytes(3)


# ---- the verifier ----------------------------------------------------------------


def verified_by(datagram, key, attribute=None):
    """The integrity attribute whose value is the HMAC this peer computes over
    `datagram` with `key`: over the message up to and including the attribute
    before it, with the Length field of the header pointing to the end of the
    integrity attribute (Sections 14.5 and 14.6) -- so a FINGERPRINT after it
    changes nothing. `attribute` is the one to check, and the first in the
    message when none is given. A MESSAGE-INTEGRITY-SHA256 of 16 to 32 bytes,
    a multiple of 4, is met by the start of the HMAC. None when there is none
    and when none matches."""
    if len(datagram) < 20:
        return None
    end = end_of(datagram)
    if end > len(datagram):
        return None
    at = 20
    while at + 4 <= end:
        kind, size = struct.unpack_from(">HH", datagram, at)
        if at + 4 + size > end:
            return None
        if kind in (MI, MI_SHA256) and attribute in (None, kind):
            # The text the HMAC is taken over: the header with its Length
            # field pointing to the end of this attribute, then everything
            # before the attribute.
            text = datagram[:2] + struct.pack(">H", at + 4 + size - 20) + datagram[4:at]
            full = hmac.new(key, text, hashlib.sha1 if kind == MI else hashlib.sha256).digest()
            value = datagram[at + 4 : at + 4 + size]
            if kind == MI:
                return kind if full == value else None
            if size % 4 == 0 and SHA256_LEAST <= size <= 32:
                return kind if full[:size] == value else None
            return None
        at += 4 + size + (-size % 4)
    return None


def end_of(datagram):
    """Where the header of a message (Section 5) says the message ends."""
    return 20 + struct.unpack_from(">H", datagram, 2)[0]


# ---- the server ----------------------------------------------------------------


class Exchange:
    """One request a foreign server answered: as it came, as the reader read
    it, what the server made of it, and the response as it went.

    `refusal` names the rule of Section 9.2.4 that answered -- "no integrity",
    "400", "unknown user", "no key", "signature" or "stale" -- and is None
    when the request was served. `verified` is the integrity attribute the
    server matched with its own HMAC, `algorithm` the one whose key it matched
    under, and `legacy` whether the request named neither password attribute.
    """

    def __init__(self, data, source):
        self.data = data
        self.source = source
        self.request = None
        self.refusal = "not a request"
        self.found = ""
        self.verified = None
        self.algorithm = None
        self.legacy = False
        self.key = None
        self.response = None

    @property
    def answer(self):
        """The response as the reader reads it; None when nothing was."""
        return None if self.response is None else wire.read(self.response)


class ForeignServer:
    """A STUN and TURN server on one loopback socket, answering requests as
    RFC 8489, Section 9.2.4 orders, in its own thread. It knows one username,
    one realm and one password.

        algorithms   what PASSWORD-ALGORITHMS its challenges list, first ones
                     first. None for a challenge whose nonce cookie announces
                     password algorithms and lists none (Section 9.2.1).
        stale        how many authenticated requests it answers 438 before it
                     serves any.
        stale_lists  whether those 438 responses carry the list, as the
                     section says they must.
        forge        sign every response with another password's key, so that
                     no client that knows the real one can verify it.
        no_mapped    leave XOR-MAPPED-ADDRESS out of every Allocate success.
                     RFC 8656, Section 7.2 has the response carry it, so this
                     is a success no client is to take for an allocation.

    What it made of each request is in `exchanges`. Its socket's traffic is in
    `lines`, in the form the programs of interop_auth/ write theirs.
    """

    def __init__(self, *, username, realm, password, algorithms=(wire.SHA256, wire.MD5), stale=0,
                 stale_lists=True, forge=False, no_mapped=False):
        self.username, self.realm, self.password = username, realm, password
        self.algorithms, self.stale, self.stale_lists, self.forge = algorithms, stale, stale_lists, forge
        self.no_mapped = no_mapped
        self.issued = {}  # each NONCE it issued: the PASSWORD-ALGORITHMS sent with it
        self._lines = []
        self._exchanges = []
        self.address = None

    def __enter__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.1)
        self.address = self.socket.getsockname()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.thread.join(timeout=5)
        self.socket.close()

    @property
    def port(self):
        return self.address[1]

    @property
    def lines(self):
        """What crossed the server's socket so far, in order."""
        return list(self._lines)

    @property
    def exchanges(self):
        """The requests that reached the server so far, in order."""
        return list(self._exchanges)

    def _serve(self):
        while not self.stopping.is_set():
            try:
                data, source = self.socket.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            self._lines.append(f"RECV peer {data.hex()}")
            exchange = self.answer_to(data, source)
            self._exchanges.append(exchange)
            if exchange.response is None:
                continue
            self.socket.sendto(exchange.response, source)
            self._lines.append(f"SEND peer {exchange.response.hex()}")

    def answer_to(self, data, source):
        """What this server makes of one datagram, and what it answers."""
        exchange = Exchange(data, source)
        try:
            request = wire.read(data)
        except wire.WireError as error:
            exchange.found = f"unreadable: {error}"
            return exchange
        if not isinstance(request, wire.Message) or request.cls != 0:
            return exchange
        exchange.request = request
        self._authenticate(exchange)
        if exchange.refusal is None:
            exchange.response = self._success(exchange)
        return exchange

    def _issue(self, retire):
        """A new NONCE, remembered with the list it goes with; `retire`, when
        given, is answered for and not accepted again."""
        if retire is not None:
            self.issued.pop(retire, None)
        value = nonce(PASSWORD_ALGORITHMS_BIT)
        self.issued[value] = None if self.algorithms is None else algorithms_value([(a, b"") for a in self.algorithms])
        return value

    def _challenge(self, request, code, retire=None):
        """A 401 or a 438 (Section 9.2.4): ERROR-CODE, REALM, a NONCE with the
        nonce cookie and -- unless this server lists none, or it is a 438
        that does not -- PASSWORD-ALGORITHMS. Nothing is signed: these
        responses SHOULD NOT carry an integrity attribute."""
        attrs = [
            (wire.ERROR_CODE, error_value(code, REASONS[code])),
            (wire.REALM, self.realm),
            (wire.NONCE, self._issue(retire)),
        ]
        if self.algorithms is not None and (code == 401 or self.stale_lists):
            attrs.append((wire.PASSWORD_ALGORITHMS, algorithms_value([(a, b"") for a in self.algorithms])))
        return message(wire.type_of(request.method, 3), request.txn, attrs)

    def _authenticate(self, exchange):
        """Section 9.2.4's bullets, in their order, for one request."""
        request = exchange.request
        listed, named = request.value(wire.PASSWORD_ALGORITHMS), request.password_algorithm()

        def refuse(which, code, found):
            exchange.refusal, exchange.found = which, found
            if code == 400:
                attrs = [(wire.ERROR_CODE, error_value(400, REASONS[400]))]
                exchange.response = message(wire.type_of(request.method, 3), request.txn, attrs)
            else:
                retire = request.value(wire.NONCE) if code == 438 else None
                exchange.response = self._challenge(request, code, retire)

        if not request.has(MI) and not request.has(MI_SHA256):
            return refuse("no integrity", 401, "no integrity attribute: 401")
        realm, nonce = request.value(wire.REALM), request.value(wire.NONCE)
        if request.value(wire.USERNAME) is None and request.value(wire.USERHASH) is None or realm is None or nonce is None:
            return refuse("400", 400, "no USERNAME or USERHASH, or no REALM, or no NONCE: 400")
        # The third bullet, under a nonce cookie that announces password
        # algorithms: a request that names neither attribute is processed as
        # though PASSWORD-ALGORITHM were MD5; one that names them must carry
        # the list this NONCE was issued with and name an algorithm on it. A
        # nonce that is not this server's has no list to compare with yet: the
        # last bullet answers it further down.
        algorithm = named
        if (wire.nonce_features(nonce) or 0) & PASSWORD_ALGORITHMS_BIT:
            issued = self.issued.get(nonce)
            if listed is None and named is None:
                algorithm = wire.MD5
            elif issued is not None and (
                listed != issued or named not in [entry for entry, _ in request.password_algorithms()]
            ):
                return refuse("400", 400, "PASSWORD-ALGORITHMS is not what this NONCE was issued with, or PASSWORD-ALGORITHM is not on it: 400")
        elif named is None:
            algorithm = wire.MD5
        exchange.legacy = listed is None and named is None
        if realm != self.realm or not (
            request.value(wire.USERNAME) == self.username or request.value(wire.USERHASH) == userhash(self.username, self.realm)
        ):
            return refuse("unknown user", 401, "not this server's user, or not in its realm: 401")
        if named is not None and request.has(MI):
            # The request names a password algorithm: Section 9.2.5 has every
            # request after a listed challenge signed with
            # MESSAGE-INTEGRITY-SHA256 only, and Appendix B.1 is one.
            return refuse("400", 400, "names a password algorithm and is signed with MESSAGE-INTEGRITY: 400")
        try:
            key = password_key(self.username, realm, self.password, algorithm)
        except ValueError:
            return refuse("no key", 401, f"PASSWORD-ALGORITHM 0x{algorithm:04x}: no key can be derived: 401")
        want = MI_SHA256 if request.has(MI_SHA256) else MI
        if verified_by(exchange.data, key, want) is None:
            return refuse("signature", 401, "a signature this server's HMAC does not match: 401")
        exchange.verified, exchange.algorithm, exchange.key = want, algorithm, key
        if self.stale or nonce not in self.issued:
            if self.stale:
                self.stale -= 1
            return refuse("stale", 438, "a nonce that is no longer valid: 438")
        exchange.refusal = None
        exchange.found = f"verified under {INTEGRITY_NAMES[want]} with the {wire.ALGORITHMS.get(algorithm, '?')} key"

    def _success(self, exchange):
        """The success a served request is answered with, signed as the last
        paragraph of Section 9.2.4 says: MESSAGE-INTEGRITY-SHA256, or
        MESSAGE-INTEGRITY for a request that named neither password
        attribute."""
        request = exchange.request
        method, txn = request.method, request.txn
        if method == wire.BINDING:
            ip, port = exchange.source[:2]
            attrs = [(wire.XOR_MAPPED_ADDRESS, xor_address((socket.inet_aton(ip), port), txn))]
        elif method == wire.ALLOCATE:
            # RFC 8656, Section 7.2: the relayed transport address, the
            # time-to-expiry, and the client's own address from the 5-tuple,
            # which TURN itself does not use and a client running ICE does.
            attrs = [
                (wire.XOR_RELAYED_ADDRESS, xor_address((socket.inet_aton(self.address[0]), self.address[1]), txn)),
                (wire.LIFETIME, lifetime(600)),
            ]
            if not self.no_mapped:
                attrs.append((wire.XOR_MAPPED_ADDRESS, xor_address((socket.inet_aton(exchange.source[0]), exchange.source[1]), txn)))
        elif method == wire.REFRESH:
            wanted = request.value(wire.LIFETIME)
            attrs = [(wire.LIFETIME, lifetime(min(struct.unpack(">I", wanted)[0], 600) if wanted else 600))]
        else:
            attrs = []
        key = exchange.key
        if self.forge:
            key = password_key(self.username, self.realm, self.password + b"s", exchange.algorithm)
        return signed(wire.type_of(method, 2), txn, attrs, key, MI if exchange.legacy else MI_SHA256)


# ---- the client ----------------------------------------------------------------


def accepted_challenge(challenge, supported):
    """What Section 9.2.5 lets a client do with a 401: (the realm, the nonce,
    PASSWORD-ALGORITHMS as it came, the algorithm chosen from it) -- the
    first on the list a key can be derived under, which is what the section
    asks a client to name. PeerError, saying which rule, when the client MUST
    NOT retry -- the nonce cookie announces password algorithms and no list
    came, or the list has nothing a key can be derived under -- and for a
    challenge that offers no password algorithms at all, which this client
    does not speak."""
    nonce, realm = challenge.value(wire.NONCE), challenge.value(wire.REALM)
    if not nonce or not realm:
        raise PeerError(f"the challenge has no NONCE or no REALM: {challenge}")
    listed = challenge.value(wire.PASSWORD_ALGORITHMS)
    if challenge.nonce_announces_password_algorithms() and listed is None:
        raise PeerError(f"the nonce announces password algorithms and the challenge lists none, so the client MUST NOT retry: {challenge}")
    algorithm = next((entry for entry, _ in challenge.password_algorithms() or [] if entry in supported), None)
    if algorithm is None:
        why = (
            "it offers no password algorithms, which this client does not speak"
            if listed is None
            else "the client MUST NOT retry: the list has no algorithm a key can be derived under"
        )
        raise PeerError(f"the challenge cannot be answered, {why}: {challenge}")
    return realm, nonce, listed, algorithm


class Attempt:
    """One authenticated request a foreign client sent, and what came back:
    both as bytes, the response as the reader read it, and whether the
    client's own HMAC verifies the response -- with which integrity attribute.
    None when it does not, or when the response carries none."""

    def __init__(self, data, response, key):
        self.data = data
        self.response = response
        self.message = wire.read(response)
        self.verified = verified_by(response, key) if self.message.has(MI) or self.message.has(MI_SHA256) else None


class ForeignClient:
    """A STUN and TURN client on one loopback socket, answering challenges as
    RFC 8489, Sections 9.2.3 and 9.2.5 say. It knows one username, one realm
    and one password, and derives a key under both password algorithms the
    registry starts with.

        fault   a request this client sends wrong on purpose, to read what a
                server answers (Section 9.2.4): "list", a PASSWORD-ALGORITHMS
                other than the one the challenge carried; "algorithm", a
                PASSWORD-ALGORITHM that is not on the list; "signature", a
                signature made with another password's key.

    The authenticated requests it sent and what came back are in `attempts`.
    Its socket's traffic is in `lines`, in the form the programs of
    interop_auth/ write theirs.
    """

    def __init__(self, port, *, username, realm, password, supported=(wire.SHA256, wire.MD5), fault=None):
        self.address = ("127.0.0.1", port)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(ANSWER_TIMEOUT)
        self.username, self.realm, self.password = username, realm, password
        self.supported, self.fault = supported, fault
        self.challenge = None
        self.realm_of_server, self.nonce, self.listed, self.algorithm = None, None, None, None
        self._lines = []
        self.attempts = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.socket.close()

    @property
    def lines(self):
        return list(self._lines)

    @property
    def local(self):
        """This client's own address, to permit a peer of an allocation."""
        ip, port = self.socket.getsockname()
        return socket.inet_aton(ip), port

    def _send(self, data):
        self.socket.sendto(data, self.address)
        self._lines.append(f"SEND peer {data.hex()}")

    def _receive(self, what):
        """One datagram from the server; PeerError when none comes."""
        try:
            data, source = self.socket.recvfrom(2048)
        except OSError as error:
            raise PeerError(f"no answer to {what}: {error}") from error
        if source != self.address:
            raise PeerError(f"answered from {source}, not {self.address}")
        self._lines.append(f"RECV peer {data.hex()}")
        return data

    def _begin(self, method, attrs=()):
        """The first request (Section 9.2.3.1), which carries none of the
        authentication attributes; the challenge it is answered, as
        accepted_challenge() reads it; and the retry."""
        self._send(message(wire.type_of(method, 0), os.urandom(12), attrs))
        self.challenge = wire.read(self._receive("the first request"))
        if self.challenge.cls != 3 or self.challenge.error_code() != 401:
            raise PeerError(f"the first request was not answered a 401: {self.challenge}")
        self.realm_of_server, self.nonce, self.listed, self.algorithm = accepted_challenge(self.challenge, self.supported)
        return self._authenticated(method, attrs)

    def _authenticated(self, method, attrs=(), peer=None):
        """A request as Section 9.2.3.2 has a subsequent one and Section 9.2.5
        has a retry: USERNAME, the challenge's REALM and NONCE,
        PASSWORD-ALGORITHMS as it came, the PASSWORD-ALGORITHM chosen from it
        and MESSAGE-INTEGRITY-SHA256, the only attribute a request after a
        listed challenge is signed with. `peer`, for a CreatePermission, is
        the address its XOR-PEER-ADDRESS names."""
        txn = os.urandom(12)
        listed, named, password = self.listed, self.algorithm, self.password
        if self.fault == "list":
            listed = algorithms_value(list(reversed(self.challenge.password_algorithms())))
        if self.fault == "algorithm":
            named = UNASSIGNED
        if self.fault == "signature":
            password += b"another"
        full = [
            (wire.USERNAME, self.username),
            (wire.REALM, self.realm_of_server),
            (wire.NONCE, self.nonce),
            (wire.PASSWORD_ALGORITHMS, listed),
            (wire.PASSWORD_ALGORITHM, algorithm_value(named)),
            *attrs,
        ]
        if peer is not None:
            full.append((wire.XOR_PEER_ADDRESS, xor_address(peer, txn)))
        key = password_key(self.username, self.realm_of_server, password, self.algorithm)
        data = signed(wire.type_of(method, 0), txn, full, key, MI_SHA256)
        self._send(data)
        response = self._receive(f"the {wire.METHODS.get(method, method)} request")
        attempt = Attempt(data, response, key)
        self.attempts.append(attempt)
        return attempt

    def binding(self):
        """A Binding: Section 9.2.3.1's first request and the retry Section
        9.2.5 asks for. One attempt, as allocate() has three."""
        return [self._begin(wire.BINDING)]

    def allocate(self, peer):
        """An allocation (RFC 8656, Sections 7.1, 10.1 and 8.1): an Allocate,
        a CreatePermission for `peer` and a Refresh with LIFETIME zero, which
        deletes it. Each after the first carries the credentials of the
        challenge (RFC 8489, Section 9.2.3.2)."""
        allocated = self._begin(wire.ALLOCATE, [(wire.REQUESTED_TRANSPORT, requested_transport())])
        if allocated.message.cls != 2:
            return [allocated]
        permitted = self._authenticated(wire.CREATE_PERMISSION, peer=peer)
        return [allocated, permitted, self._authenticated(wire.REFRESH, [(wire.LIFETIME, lifetime(0))])]


# ---- the check ----------------------------------------------------------------
#
# The vectors are stun_wire's, read out of the RFCs' text; the usernames and
# the passwords are built from what the sections name, never typed as bytes.

SHORT_TERM = b"VOkJxbRl1RmTxUk/WvJxBt"  # RFC 5769, Section 2.1
MATRIX = "".join(chr(c) for c in (0x30DE, 0x30C8, 0x30EA, 0x30C3, 0x30AF, 0x30B9)).encode()  # Section 2.4
AFTER_SASLPREP = b"TheMatrIX"  # Section 2.4: the password after processing
REALM = b"example.org"
SOURCE = ("127.0.0.1", 40000)


def _b1_request(txn, attrs, key, **how):
    """B.1's request as this peer writes it."""
    return signed(wire.type_of(wire.BINDING, 0), txn, attrs, key, MI_SHA256, **how)


def check():
    """Holds the writer, the verifier, the server and the client's reading of
    a challenge to the vectors and to the sections; returns how many claims
    it found true. Raises AssertionError at the first that is not."""
    claims = 0

    def that(condition, what):
        nonlocal claims
        assert condition, what
        claims += 1

    txn_5769 = bytes.fromhex("b7e7a701bc34d686fa87dfae")

    # RFC 5769, Section 2.1: a short-term request. The key is the password
    # (RFC 8489, Section 9.1.1); USERNAME comes padded with spaces.
    request = with_fingerprint(
        signed(
            wire.type_of(wire.BINDING, 0),
            txn_5769,
            [
                (wire.SOFTWARE, b"STUN test client"),
                (0x0024, bytes.fromhex("6e0001ff")),  # PRIORITY (RFC 8445)
                (0x8029, bytes.fromhex("932ff9b151263b36")),  # ICE-CONTROLLED (RFC 8445)
                (wire.USERNAME, b"evtj:h6vY", b" "),
            ],
            SHORT_TERM,
            MI,
        )
    )
    that(request == wire.RFC5769_2_1, "5769 2.1: the request, byte for byte")

    # Section 2.2: the response, to the address the section names. Its
    # SOFTWARE, like the USERNAME of 2.1, is padded with a space.
    response = with_fingerprint(
        signed(
            wire.type_of(wire.BINDING, 2),
            txn_5769,
            [
                (wire.SOFTWARE, b"test vector", b" "),
                (wire.XOR_MAPPED_ADDRESS, xor_address((socket.inet_aton("192.0.2.1"), 32853), txn_5769)),
            ],
            SHORT_TERM,
            MI,
        )
    )
    that(response == wire.RFC5769_2_2, "5769 2.2: the response, byte for byte")

    # Section 2.4: a long-term request under MD5 (RFC 8489, Section 9.2.2).
    that(MATRIX == wire.read(wire.RFC5769_2_4).value(wire.USERNAME), "5769 2.4: the username the section names is the one on the wire")
    md5 = password_key(MATRIX, REALM, AFTER_SASLPREP, wire.MD5)
    long_term = signed(
        wire.type_of(wire.BINDING, 0),
        bytes.fromhex("78ad3433c6ad72c029da412e"),
        [
            (wire.USERNAME, MATRIX),
            (wire.NONCE, b"f//499k954d6OL34oL9FSTvy64sA"),
            (wire.REALM, REALM),
        ],
        md5,
        MI,
    )
    that(long_term == wire.RFC5769_2_4, "5769 2.4: the request, byte for byte")

    # RFC 8489, Appendix B.1: the same user under SHA-256 (Section 18.5.1.2),
    # USERHASH for USERNAME (Section 14.4) and MESSAGE-INTEGRITY-SHA256.
    sha256 = password_key(MATRIX, REALM, AFTER_SASLPREP, wire.SHA256)
    corrected = wire.read(wire.RFC8489_B1_CORRECTED)
    b1_attrs = [
        (wire.USERHASH, userhash(MATRIX, REALM)),
        (wire.NONCE, corrected.value(wire.NONCE)),
        (wire.REALM, REALM),
        (wire.PASSWORD_ALGORITHM, algorithm_value(wire.SHA256)),
    ]
    that(_b1_request(corrected.txn, b1_attrs, sha256) == wire.RFC8489_B1_CORRECTED,
         "8489 B.1: the request as erratum EID 6268 corrected it, byte for byte")
    # As printed, the Length field counts the header too, and the
    # MESSAGE-INTEGRITY-SHA256 printed is the HMAC of that message: a verifier
    # that takes the field as it finds it confirms both.
    printed = wire.RFC8489_B_1
    as_printed = printed[:2] + struct.pack(">H", 0x9C) + printed[4 : len(printed) - 36]
    that(len(printed) == 156 and hmac.new(sha256, as_printed, hashlib.sha256).digest() == printed[-32:],
         "8489 B.1: the printed MESSAGE-INTEGRITY-SHA256 is the HMAC of the message with the printed Length field")

    # Sections 14.5 and 14.6: the verifier, on datagrams it did not write.
    that(verified_by(wire.RFC5769_2_2, SHORT_TERM) == MI, "14.5: 5769 2.2 verifies under its password, FINGERPRINT after the integrity")
    that(verified_by(wire.RFC5769_2_1, SHORT_TERM) == MI, "14.5: 5769 2.1 verifies under its password")
    that(verified_by(wire.RFC5769_2_4, md5) == MI, "9.2.2: 5769 2.4 verifies under the key of its username, realm and password")
    that(verified_by(wire.RFC8489_B1_CORRECTED, sha256) == MI_SHA256, "18.5.1.2: B.1 verifies under the SHA-256 key")
    that(verified_by(wire.RFC5769_2_4, sha256) is None, "the key of another algorithm does not verify a signature")
    tampered = wire.RFC5769_2_4[:-1] + bytes([wire.RFC5769_2_4[-1] ^ 1])
    that(verified_by(tampered, md5) is None, "a MESSAGE-INTEGRITY changed by one bit does not verify")
    tampered = bytearray(wire.RFC8489_B1_CORRECTED)
    tampered[108] ^= 1  # the first byte of the REALM value
    that(verified_by(bytes(tampered), sha256) is None, "14.6: a REALM changed by one bit does not verify")
    # Section 14.6: a truncated MESSAGE-INTEGRITY-SHA256, 16 at the least.
    txn = os.urandom(12)
    cut = {size: _b1_request(txn, b1_attrs, sha256, cut=size) for size in (12, 16, 20, 24, 28)}
    that(all(verified_by(cut[size], sha256) == MI_SHA256 for size in (16, 20, 24, 28)),
         "14.6: a MESSAGE-INTEGRITY-SHA256 of 16, 20, 24 or 28 bytes verifies")
    that(verified_by(cut[12], sha256) is None, "14.6: one of 12 bytes does not verify")
    # Section 14.5: MESSAGE-INTEGRITY is 20 bytes, and no shorter.
    short = signed(wire.type_of(wire.BINDING, 0), txn, b1_attrs, md5, MI, cut=16)
    that(verified_by(short, md5) is None, "14.5: a MESSAGE-INTEGRITY of 16 bytes does not verify")

    # The sections' own shapes.
    that(nonce(PASSWORD_ALGORITHMS_BIT).startswith(wire.COOKIE + b"gAAA"), "9.2: the nonce cookie of Password algorithms alone")
    that(nonce(2).startswith(wire.COOKIE + b"AAAC") and corrected.value(wire.NONCE).startswith(nonce(2)[:13]),
         "9.2: B.1's NONCE starts with the cookie of a feature bit this peer does not use")
    that(userhash(MATRIX, REALM) == corrected.value(wire.USERHASH), "14.4: B.1's USERHASH")
    that(password_key(b"user", b"realm", b"pass", wire.MD5) == bytes.fromhex("8493fbc53ba582fb4c044c456bdc40eb"),
         "9.2.2: the key of the section's example")
    that(algorithm_value(wire.SHA256) == corrected.value(wire.PASSWORD_ALGORITHM), "14.12: B.1's PASSWORD-ALGORITHM")
    that(algorithms_value([(wire.SHA256, b""), (wire.MD5, b"")]) == wire.read(wire.OUR_CHALLENGE).value(wire.PASSWORD_ALGORITHMS),
         "14.11: the list as this library's server wrote it")
    # Section 14.11: an algorithm, the length of its parameters before the
    # padding, the parameters, padded to 32 bits as an attribute is.
    that(algorithms_value([(wire.SHA256, b"\x01\x02\x03")]) == bytes.fromhex("0002000301020300"),
         "14.11: an algorithm with three bytes of parameters")
    that(error_value(401, b"Unauthorized") == wire.read(wire.COTURN_CHALLENGE).value(wire.ERROR_CODE), "14.8: the 401 as coturn wrote it")
    that(error_value(438, b"")[:4] == bytes.fromhex("00000426"), "14.8: 438 is the class 4 and the number 38")
    that(lifetime(0x01020304) == bytes.fromhex("01020304"), "RFC 8656 18.2: LIFETIME is 32 bits")
    # RFC 8656, Section 18.8: the protocol first, 17, then RFFU. (The first
    # draft of this shape packed 17 as a 32-bit count, protocol last.)
    that(requested_transport() == wire.read(wire.COTURN_ALLOCATE).value(wire.REQUESTED_TRANSPORT),
         "RFC 8656 18.8: REQUESTED-TRANSPORT as coturn's client wrote it")

    # Section 9.2.4: the server, on the two long-term requests of the
    # documents, which nobody here signed. Their nonces are taken as ones it
    # issued: B.1's cookie announces no password algorithms, so there is no
    # list to remember with it.
    server = ForeignServer(username=MATRIX, realm=REALM, password=AFTER_SASLPREP)
    server.issued[wire.read(wire.RFC5769_2_4).value(wire.NONCE)] = None
    server.issued[corrected.value(wire.NONCE)] = None
    served = server.answer_to(wire.RFC5769_2_4, SOURCE)
    that((served.refusal, served.verified, served.algorithm, served.legacy) == (None, MI, wire.MD5, True),
         "9.2.4: the server verifies 5769 2.4 with its own HMAC, as MD5")
    that(verified_by(served.response, md5, MI) == MI and not served.answer.has(MI_SHA256) and served.answer.cls == 2,
         "9.2.4: and answers it under MESSAGE-INTEGRITY")
    served = server.answer_to(wire.RFC8489_B1_CORRECTED, SOURCE)
    that((served.refusal, served.verified, served.algorithm, served.legacy) == (None, MI_SHA256, wire.SHA256, False),
         "9.2.4: the server verifies B.1 with its own HMAC, under SHA-256")
    that(verified_by(served.response, sha256, MI_SHA256) == MI_SHA256 and not served.answer.has(MI),
         "9.2.4: and answers it under MESSAGE-INTEGRITY-SHA256 alone")
    tampered = bytearray(wire.RFC8489_B1_CORRECTED)
    tampered[-1] ^= 1
    refused = server.answer_to(bytes(tampered), SOURCE)
    that((refused.refusal, refused.answer.error_code(), refused.answer.has(MI), refused.answer.has(MI_SHA256)) == ("signature", 401, False, False)
         and refused.answer.nonce_announces_password_algorithms() and bool(refused.answer.value(wire.NONCE)),
         "9.2.4: a request whose signature does not match is answered 401, with REALM and a NONCE and nothing signed")
    other_user = signed(
        wire.type_of(wire.BINDING, 0), os.urandom(12),
        [
            (wire.USERNAME, b"someone else"), (wire.REALM, REALM), (wire.NONCE, corrected.value(wire.NONCE)),
            (wire.PASSWORD_ALGORITHM, algorithm_value(wire.SHA256)),
        ],
        sha256, MI_SHA256,
    )
    refused = server.answer_to(other_user, SOURCE)
    that(refused.refusal == "unknown user" and refused.answer.error_code() == 401
         and refused.answer.password_algorithms() == [(wire.SHA256, b""), (wire.MD5, b"")],
         "9.2.4: a user the server does not know is answered 401 with a nonce and the list")
    # The same user, signed with the same key, in another realm.
    other_realm = signed(
        wire.type_of(wire.BINDING, 0), os.urandom(12),
        [
            (wire.USERHASH, userhash(MATRIX, REALM)), (wire.REALM, b"other.org"), (wire.NONCE, corrected.value(wire.NONCE)),
            (wire.PASSWORD_ALGORITHM, algorithm_value(wire.SHA256)),
        ],
        sha256, MI_SHA256,
    )
    refused = server.answer_to(other_realm, SOURCE)
    that(refused.refusal == "unknown user" and refused.answer.error_code() == 401 and refused.answer.value(wire.REALM) == REALM,
         "9.2.4: a request in another realm is answered 401 in the server's own realm")
    # A server made to forge: the request is verified and answered, and no
    # client that knows the password can verify the answer.
    forging = ForeignServer(username=MATRIX, realm=REALM, password=AFTER_SASLPREP, forge=True)
    forging.issued[corrected.value(wire.NONCE)] = None
    served = forging.answer_to(wire.RFC8489_B1_CORRECTED, SOURCE)
    that(served.refusal is None and served.answer.has(MI_SHA256) and verified_by(served.response, sha256) is None,
         "a forging server answers a verified request with a signature the real key does not verify")
    bare = message(wire.type_of(wire.BINDING, 0), os.urandom(12), [])
    challenged = server.answer_to(bare, SOURCE)
    that((challenged.refusal, challenged.answer.error_code(), challenged.answer.text(wire.REALM).encode(), challenged.answer.password_algorithms())
         == ("no integrity", 401, REALM, [(wire.SHA256, b""), (wire.MD5, b"")]) and challenged.answer.nonce_announces_password_algorithms(),
         "9.2.4: a request with no integrity attribute is answered 401 with the realm, a cookie and the list")
    # Section 9.2.1: a challenge can announce the feature and list nothing.
    quiet = ForeignServer(username=MATRIX, realm=REALM, password=AFTER_SASLPREP, algorithms=None)
    challenged = quiet.answer_to(bare, SOURCE)
    that(challenged.answer.nonce_announces_password_algorithms() and challenged.answer.password_algorithms() is None,
         "9.2.1: the server that lists none still announces password algorithms in its cookie")

    # The third bullet, under a nonce this server issued: the list has to be
    # the one it was issued with, the algorithm on it, and a request that
    # names one is signed with MESSAGE-INTEGRITY-SHA256.
    issued = server.answer_to(bare, SOURCE).answer.value(wire.NONCE)

    def named_request(nonce_value, listed, named, key, integrity=MI_SHA256):
        return signed(
            wire.type_of(wire.BINDING, 0), os.urandom(12),
            [
                (wire.USERNAME, MATRIX), (wire.REALM, REALM), (wire.NONCE, nonce_value),
                (wire.PASSWORD_ALGORITHMS, listed), (wire.PASSWORD_ALGORITHM, algorithm_value(named)),
            ],
            key, integrity,
        )

    both = algorithms_value([(wire.SHA256, b""), (wire.MD5, b"")])
    right = named_request(issued, both, wire.SHA256, sha256)
    served = server.answer_to(right, SOURCE)
    that(served.refusal is None and served.verified == MI_SHA256 and served.algorithm == wire.SHA256,
         "9.2.4: a request with the list as issued and an algorithm on it is served")
    for wrong, what in (
        (named_request(issued, algorithms_value([(wire.MD5, b""), (wire.SHA256, b"")]), wire.SHA256, sha256), "another list"),
        (named_request(issued, both, UNASSIGNED, sha256), "an algorithm not on it"),
        (named_request(issued, both, wire.SHA256, sha256, MI), "MESSAGE-INTEGRITY where it names an algorithm"),
    ):
        refused = server.answer_to(wrong, SOURCE)
        that((refused.refusal, refused.answer.error_code(), refused.answer.has(MI), refused.answer.has(MI_SHA256))
             == ("400", 400, False, False), f"9.2.4: a request with {what} is answered 400")
    # The last bullet: a nonce answered 438 is not accepted again, and the
    # 438 carries a new NONCE, the REALM and the list.
    ageing = ForeignServer(username=MATRIX, realm=REALM, password=AFTER_SASLPREP, stale=1)
    ageing.issued[corrected.value(wire.NONCE)] = None
    first = ageing.answer_to(wire.RFC8489_B1_CORRECTED, SOURCE)
    renewed = first.answer.value(wire.NONCE)
    that((first.refusal, first.answer.error_code(), first.answer.value(wire.REALM), first.answer.password_algorithms())
         == ("stale", 438, REALM, [(wire.SHA256, b""), (wire.MD5, b"")]) and renewed != corrected.value(wire.NONCE)
         and not first.answer.has(MI) and not first.answer.has(MI_SHA256),
         "9.2.4: the first authenticated request is answered 438 with a new NONCE, the REALM and the list")
    again = ageing.answer_to(wire.RFC8489_B1_CORRECTED, SOURCE)
    that((again.refusal, again.answer.error_code()) == ("stale", 438), "9.2.4: the nonce that was answered 438 is not valid any more")
    served = ageing.answer_to(named_request(renewed, both, wire.SHA256, sha256), SOURCE)
    that(served.refusal is None and served.verified == MI_SHA256 and served.answer.cls == 2,
         "9.2.4: the request that carries the renewed nonce is served")
    ageing = ForeignServer(username=MATRIX, realm=REALM, password=AFTER_SASLPREP, stale=1, stale_lists=False)
    ageing.issued[corrected.value(wire.NONCE)] = None
    first = ageing.answer_to(wire.RFC8489_B1_CORRECTED, SOURCE)
    that(first.answer.error_code() == 438 and first.answer.password_algorithms() is None and first.answer.nonce_announces_password_algorithms(),
         "a 438 made to come without the list, as older servers send it")

    # Section 9.2.5: what a client makes of a challenge.
    listed = algorithms_value([(wire.SHA256, b""), (wire.MD5, b"")])
    offer = message(wire.type_of(wire.BINDING, 3), os.urandom(12), [
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.REALM, REALM), (wire.NONCE, nonce(PASSWORD_ALGORITHMS_BIT)),
        (wire.PASSWORD_ALGORITHMS, listed),
    ])
    that(accepted_challenge(wire.read(offer), (wire.SHA256, wire.MD5))[2:] == (listed, wire.SHA256),
         "9.2.5: the list goes back as it came, and the first algorithm supported on it is named")
    other = message(wire.type_of(wire.BINDING, 3), os.urandom(12), [
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.REALM, REALM), (wire.NONCE, nonce(PASSWORD_ALGORITHMS_BIT)),
        (wire.PASSWORD_ALGORITHMS, algorithms_value([(UNASSIGNED, b""), (wire.MD5, b""), (wire.SHA256, b"")])),
    ])
    that(accepted_challenge(wire.read(other), (wire.SHA256, wire.MD5))[3] == wire.MD5,
         "9.2.5: an algorithm nobody can derive a key under is passed over")
    # The section asks for the list to go back whatever the nonce carries.
    uncookied = message(wire.type_of(wire.BINDING, 3), os.urandom(12), [
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.REALM, REALM), (wire.NONCE, os.urandom(16).hex().encode()),
        (wire.PASSWORD_ALGORITHMS, listed),
    ])
    that(accepted_challenge(wire.read(uncookied), (wire.SHA256, wire.MD5))[2:] == (listed, wire.SHA256),
         "9.2.5: a list is answered though the nonce carries no cookie")
    def refused(message_, words):
        try:
            accepted_challenge(wire.read(message_), (wire.SHA256, wire.MD5))
        except PeerError as error:
            that(words in str(error), f"9.2.5: a refusal says {words!r}: {error}")
        else:
            raise AssertionError(f"9.2.5: a challenge that cannot be answered was accepted; its refusal was to say {words!r}")

    refused(message(wire.type_of(wire.BINDING, 3), os.urandom(12), [  # the cookie, and no list
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.REALM, REALM), (wire.NONCE, nonce(PASSWORD_ALGORITHMS_BIT)),
    ]), "lists none")
    refused(message(wire.type_of(wire.BINDING, 3), os.urandom(12), [  # nothing a key can be derived under
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.REALM, REALM), (wire.NONCE, nonce(PASSWORD_ALGORITHMS_BIT)),
        (wire.PASSWORD_ALGORITHMS, algorithms_value([(UNASSIGNED, b"")])),
    ]), "MUST NOT retry")
    refused(message(wire.type_of(wire.BINDING, 3), os.urandom(12), [  # no realm
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.NONCE, nonce(PASSWORD_ALGORITHMS_BIT)),
        (wire.PASSWORD_ALGORITHMS, listed),
    ]), "no NONCE or no REALM")
    refused(message(wire.type_of(wire.BINDING, 3), os.urandom(12), [  # a legacy challenge
        (wire.ERROR_CODE, error_value(401, REASONS[401])), (wire.REALM, REALM), (wire.NONCE, os.urandom(16).hex().encode()),
    ]), "does not speak")

    # The two roles against each other over a loopback socket: the server's
    # thread and socket, and the client's writer. (A draft had two methods of
    # one name here, the thread died at its first datagram, and every claim
    # above still held: none of them had started the thread.)
    alice = dict(username=b"alice", realm=b"example.org", password=b"secret")
    with ForeignServer(**alice) as serving:
        with ForeignClient(serving.port, **alice) as asking:
            served = asking.binding()[0]
            that(served.verified == MI_SHA256 and served.message.cls == 2 and served.message.has(wire.XOR_MAPPED_ADDRESS)
                 and serving.exchanges[-1].refusal is None and serving.exchanges[-1].algorithm == wire.SHA256,
                 "this peer's client and server agree on a Binding over a socket, under SHA-256")
            served = asking.allocate(asking.local)
            that([attempt.message.cls for attempt in served] == [2, 2, 2]
                 and [attempt.message.method_name for attempt in served] == ["Allocate", "CreatePermission", "Refresh"]
                 and all(attempt.verified == MI_SHA256 for attempt in served)
                 and served[0].message.has(wire.XOR_RELAYED_ADDRESS) and served[0].message.value(wire.LIFETIME) == lifetime(600)
                 and served[2].message.value(wire.LIFETIME) == lifetime(0),
                 "this peer's client and server agree on an allocation over a socket")
            that(served[0].message.has(wire.XOR_MAPPED_ADDRESS),
                 "8656 7.2: the peer's own Allocate success carries the client's address, the third attribute the section lists")
    # Made to leave that one out: the shape the driver's P13 holds this
    # library's client on, so the instrument is seen to make it first.
    with ForeignServer(**alice, no_mapped=True) as lacking:
        with ForeignClient(lacking.port, **alice) as asking:
            served = asking.allocate(asking.local)
            that(served[0].message.cls == 2 and served[0].message.has(wire.XOR_RELAYED_ADDRESS)
                 and served[0].message.value(wire.LIFETIME) == lifetime(600)
                 and not served[0].message.has(wire.XOR_MAPPED_ADDRESS),
                 "8656 7.2: made to, the peer's Allocate success has the relayed address and the lifetime and no XOR-MAPPED-ADDRESS")
    with ForeignServer(**alice, algorithms=None) as serving:
        with ForeignClient(serving.port, **alice) as asking:
            try:
                asking.binding()
            except PeerError as error:
                that("lists none" in str(error), "over a socket: the client refuses the challenge that lists none")
            else:
                raise AssertionError("over a socket: the client answered the challenge that lists none")
            that(len(serving.exchanges) == 1, "over a socket: one request reached the server that lists none")
    return claims


if __name__ == "__main__":
    print(f"rfc8489_peer: {check()} claims true")
