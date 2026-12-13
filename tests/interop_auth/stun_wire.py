#!/usr/bin/env python3
"""A reader of STUN datagrams as RFC 8489 lays them out: the header of
Section 5 and the attributes of Section 14. It is written from the RFC and
shares nothing with this library's decoder, so that the interoperability
driver (tests/run_coturn_auth.py) reads with it what each side put on the
wire. A ChannelData message (RFC 8656, Section 12.4) is told by its first
bits: the two most significant bits of a STUN message are zero, and a channel
number runs from 0x4000 to 0x4FFF. The attributes are named as RFC 8489
Section 18.3 and RFC 8656 Section 18 name them, and the nonce cookie of
RFC 8489 Section 9.2 is read from a NONCE.

An instrument is checked before it is trusted. check() reads datagrams whose
bytes nobody here chose -- the test vectors of RFC 5769 Sections 2.1, 2.2
and 2.4 and RFC 8489 Appendix B.1, and three datagrams captured on
2026-12-12: two of coturn 4.6.1 and one of this library's server, whose
literals a script printed out of the saved logs -- and holds what it reads to
what those documents say is in them. Appendix B.1 as printed is among them:
its length field counts the header, which erratum EID 6268 corrects, so the
reader must refuse it; the corrected vector is how tests/stun_tests.cpp holds
it. The rest of check() is shapes built here from what a section says, each
named with the section it comes from.

    python3 tests/interop_auth/stun_wire.py
"""
import base64
import binascii
import struct

MAGIC = 0x2112A442

# Attribute types (RFC 8489, Section 18.3).
USERNAME = 0x0006
MESSAGE_INTEGRITY = 0x0008
ERROR_CODE = 0x0009
REALM = 0x0014
NONCE = 0x0015
MESSAGE_INTEGRITY_SHA256 = 0x001C
PASSWORD_ALGORITHM = 0x001D
USERHASH = 0x001E
XOR_MAPPED_ADDRESS = 0x0020
PASSWORD_ALGORITHMS = 0x8002
MAPPED_ADDRESS = 0x0001
SOFTWARE = 0x8022
FINGERPRINT = 0x8028

# The attribute types TURN adds (RFC 8656, Section 18).
CHANNEL_NUMBER = 0x000C
LIFETIME = 0x000D
XOR_PEER_ADDRESS = 0x0012
DATA = 0x0013
XOR_RELAYED_ADDRESS = 0x0016
REQUESTED_ADDRESS_FAMILY = 0x0017
EVEN_PORT = 0x0018
REQUESTED_TRANSPORT = 0x0019
DONT_FRAGMENT = 0x001A
RESERVATION_TOKEN = 0x0022

# STUN methods (RFC 8489, Section 18.2; RFC 8656, Section 17).
BINDING = 0x001
ALLOCATE = 0x003
REFRESH = 0x004
SEND = 0x006
CREATE_PERMISSION = 0x008
CHANNEL_BIND = 0x009

# The password algorithms the registry starts with (RFC 8489, Section 18.5.1).
MD5 = 0x0001
SHA256 = 0x0002

CLASSES = ("request", "indication", "success", "error")
NAMES = {
    USERNAME: "USERNAME",
    MESSAGE_INTEGRITY: "MESSAGE-INTEGRITY",
    ERROR_CODE: "ERROR-CODE",
    REALM: "REALM",
    NONCE: "NONCE",
    MESSAGE_INTEGRITY_SHA256: "MESSAGE-INTEGRITY-SHA256",
    PASSWORD_ALGORITHM: "PASSWORD-ALGORITHM",
    USERHASH: "USERHASH",
    XOR_MAPPED_ADDRESS: "XOR-MAPPED-ADDRESS",
    PASSWORD_ALGORITHMS: "PASSWORD-ALGORITHMS",
    MAPPED_ADDRESS: "MAPPED-ADDRESS",
    SOFTWARE: "SOFTWARE",
    FINGERPRINT: "FINGERPRINT",
    CHANNEL_NUMBER: "CHANNEL-NUMBER",
    LIFETIME: "LIFETIME",
    XOR_PEER_ADDRESS: "XOR-PEER-ADDRESS",
    DATA: "DATA",
    XOR_RELAYED_ADDRESS: "XOR-RELAYED-ADDRESS",
    REQUESTED_ADDRESS_FAMILY: "REQUESTED-ADDRESS-FAMILY",
    EVEN_PORT: "EVEN-PORT",
    REQUESTED_TRANSPORT: "REQUESTED-TRANSPORT",
    DONT_FRAGMENT: "DONT-FRAGMENT",
    RESERVATION_TOKEN: "RESERVATION-TOKEN",
}
METHODS = {
    BINDING: "Binding",
    ALLOCATE: "Allocate",
    REFRESH: "Refresh",
    SEND: "Send",
    CREATE_PERMISSION: "CreatePermission",
    CHANNEL_BIND: "ChannelBind",
}
ALGORITHMS = {MD5: "MD5", SHA256: "SHA-256"}

# The nonce cookie (RFC 8489, Section 9.2): a NONCE may start with these
# nine characters and four more, the base64 of 24 STUN Security Feature bits
# "with bit 0 as the most significant bit of the first byte and bit 23 as
# the least significant bit of the third byte". Bit 0 is the Password
# algorithms feature (Section 18.1).
COOKIE = b"obMatJos2"
PASSWORD_ALGORITHMS_BIT = 1 << 23


class WireError(ValueError):
    """The datagram is not a STUN message, or not the one its header says."""


class Attr:
    """One attribute: its type and its value without the padding."""

    def __init__(self, kind, value):
        self.kind = kind
        self.value = value


class Message:
    """A STUN message: the class and the method of its type, its transaction
    id and its attributes, in the order they are in."""

    def __init__(self, cls, method, txn, attrs):
        self.cls = cls  # 0 request, 1 indication, 2 success, 3 error
        self.method = method
        self.txn = txn
        self.attrs = attrs

    @property
    def class_name(self):
        return CLASSES[self.cls]

    @property
    def method_name(self):
        return METHODS.get(self.method, f"0x{self.method:03x}")

    def value(self, kind):
        """The value of the first attribute of this type, or None."""
        return next((a.value for a in self.attrs if a.kind == kind), None)

    def has(self, kind):
        return self.value(kind) is not None

    def text(self, kind):
        """The value of the first attribute of this type, as text."""
        value = self.value(kind)
        return None if value is None else value.decode("ascii", "replace")

    def error_code(self):
        """The number in ERROR-CODE (Section 14.8), or None."""
        value = self.value(ERROR_CODE)
        if value is None or len(value) < 4:
            return None
        return (value[2] & 0x07) * 100 + value[3]

    def password_algorithm(self):
        """The algorithm PASSWORD-ALGORITHM names (Section 14.12), or None."""
        value = self.value(PASSWORD_ALGORITHM)
        return None if value is None or len(value) < 2 else struct.unpack(">H", value[:2])[0]

    def password_algorithms(self):
        """PASSWORD-ALGORITHMS as a list of (algorithm, parameters) in its
        order (Section 14.11), or None when the attribute is absent."""
        value = self.value(PASSWORD_ALGORITHMS)
        if value is None:
            return None
        out, at = [], 0
        while at < len(value):
            if at + 4 > len(value):
                raise WireError(f"PASSWORD-ALGORITHMS: an entry cut short at {at}")
            algorithm, length = struct.unpack_from(">HH", value, at)
            if at + 4 + length > len(value):
                raise WireError("PASSWORD-ALGORITHMS: parameters longer than the attribute")
            out.append((algorithm, value[at + 4 : at + 4 + length]))
            at += 4 + length + (-length % 4)
        return out

    def nonce_features(self):
        """The STUN Security Feature bits of this message's nonce cookie
        (RFC 8489, Section 9.2), or None when it has no NONCE or no cookie."""
        nonce = self.value(NONCE)
        return None if nonce is None else nonce_features(nonce)

    def nonce_announces_password_algorithms(self):
        """Whether the nonce cookie sets bit 0, Password algorithms."""
        features = self.nonce_features()
        return features is not None and bool(features & PASSWORD_ALGORITHMS_BIT)

    def address(self, kind):
        """The (address, port) of a XOR-*-ADDRESS attribute of this message
        (RFC 8489, Section 14.2), or None when it has none."""
        value = self.value(kind)
        return None if value is None else xored_address(value)

    def channel_number(self):
        """The channel number of CHANNEL-NUMBER (RFC 8656, Section 18.1: 16
        bits, then two that are ignored), or None when it has none."""
        value = self.value(CHANNEL_NUMBER)
        if value is None:
            return None
        if len(value) != 4:
            raise WireError(f"CHANNEL-NUMBER is {len(value)} bytes, 4 wanted")
        return struct.unpack_from(">H", value)[0]

    def __str__(self):
        parts = []
        for a in self.attrs:
            name = NAMES.get(a.kind, f"0x{a.kind:04x}")
            if a.kind in (ERROR_CODE,):
                parts.append(f"{name}={self.error_code()}")
            elif a.kind in (USERNAME, REALM, NONCE):
                parts.append(f"{name}={a.value.decode('ascii', 'replace')!r}")
            elif a.kind == PASSWORD_ALGORITHM:
                parts.append(f"{name}={ALGORITHMS.get(self.password_algorithm(), '?')}")
            elif a.kind == PASSWORD_ALGORITHMS:
                listed = ",".join(ALGORITHMS.get(algo, f"0x{algo:04x}") for algo, _ in self.password_algorithms())
                parts.append(f"{name}=[{listed}]")
            else:
                parts.append(name if a.kind >= 0x8000 else f"{name}({len(a.value)})")
        return f"{self.method_name} {self.class_name} " + " ".join(parts)


class ChannelData:
    """A ChannelData message (RFC 8656, Section 12.4): a channel number and data."""

    def __init__(self, number, data):
        self.number = number
        self.data = data

    def __str__(self):
        return f"ChannelData 0x{self.number:04x} ({len(self.data)} bytes)"


def type_of(method, cls):
    """The message type of a method and a class (RFC 8489, Appendix A)."""
    return ((method & 0x1F80) << 2) | ((method & 0x0070) << 1) | (method & 0x000F) | ((cls & 2) << 7) | ((cls & 1) << 4)


def method_of(type_):
    """The method of a message type (RFC 8489, Appendix A)."""
    return ((type_ & 0x3E00) >> 2) | ((type_ & 0x00E0) >> 1) | (type_ & 0x000F)


def class_of(type_):
    """The class of a message type (RFC 8489, Appendix A)."""
    return ((type_ & 0x0100) >> 7) | ((type_ & 0x0010) >> 4)


def nonce_features(nonce):
    """The 24 STUN Security Feature bits of a NONCE value's nonce cookie
    (RFC 8489, Section 9.2), as one number; None when the value does not
    start with a cookie. Says whether the bits are set, not whether they
    should be."""
    if not nonce.startswith(COOKIE) or len(nonce) < len(COOKIE) + 4:
        return None
    try:
        features = base64.b64decode(nonce[len(COOKIE) : len(COOKIE) + 4], validate=True)
    except binascii.Error:
        return None
    return None if len(features) != 3 else int.from_bytes(features, "big")


def xored_address(value):
    """An IPv4 XOR-MAPPED-ADDRESS, XOR-PEER-ADDRESS or XOR-RELAYED-ADDRESS
    value (RFC 8489, Section 14.2) as (address, port): the port with the
    magic cookie's first 16 bits XORed back, the address with the cookie.
    WireError for any other shape, so that an address of another family is
    never read as one of this: the value is 8 bytes, its family byte 0x01."""
    if len(value) == 8 and value[1] == 0x01:
        port = struct.unpack_from(">H", value, 2)[0] ^ (MAGIC >> 16)
        address = struct.unpack_from(">I", value, 4)[0] ^ MAGIC
        return ".".join(str((address >> shift) & 0xFF) for shift in (24, 16, 8, 0)), port
    raise WireError(f"not an IPv4 XOR address: {value.hex()}")


def read(datagram):
    """A Message or a ChannelData. WireError for any other datagram, for a
    datagram shorter than its header says, and for bytes after its end."""
    if len(datagram) < 4:
        raise WireError(f"not a message: {len(datagram)} bytes")
    word, length = struct.unpack_from(">HH", datagram)
    if 0x4000 <= word < 0x5000:
        # A ChannelData message is four bytes and its data, which can be none.
        if len(datagram) != 4 + length:
            raise WireError(f"ChannelData says {length} bytes, the datagram has {len(datagram) - 4}")
        return ChannelData(word, datagram[4:])
    if len(datagram) < 20:
        raise WireError(f"not a STUN message: {len(datagram)} bytes")
    if word & 0xC000:
        raise WireError(f"the two most significant bits are set: 0x{word:04x}")
    if datagram[4:8] != struct.pack(">I", MAGIC):
        raise WireError("no magic cookie")
    if len(datagram) < 20 + length:
        raise WireError(f"the header says {length} bytes, the datagram has {len(datagram) - 20}")
    if len(datagram) > 20 + length:
        raise WireError(f"{len(datagram) - 20 - length} bytes after the message")
    attrs, at = [], 20
    while at < 20 + length:
        if at + 4 > 20 + length:
            raise WireError(f"an attribute header cut short at {at}")
        kind, size = struct.unpack_from(">HH", datagram, at)
        if at + 4 + size > 20 + length:
            raise WireError(f"attribute 0x{kind:04x} is longer than the message")
        attrs.append(Attr(kind, datagram[at + 4 : at + 4 + size]))
        # Every attribute ends on a 32-bit boundary (Section 14).
        at += 4 + size + (-size % 4)
    message = Message(class_of(word), method_of(word), datagram[8:20], attrs)
    # A list that cannot be walked to its end is refused with its datagram.
    message.password_algorithms()
    return message


def describe(datagram):
    """One line for a log: what the datagram is, or why it cannot be read."""
    try:
        return str(read(datagram))
    except WireError as error:
        return f"UNREADABLE ({error}): {datagram.hex()}"


# ---- the check ----------------------------------------------------------------
#
# The vectors, read out of the RFCs' text by tools/rfc_tool.py and out of the
# repository's own test file, never transcribed by hand.
RFC5769_2_1 = bytes.fromhex(
    "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e20746573"
    "7420636c69656e74002400046e0001ff80290008932ff9b151263b3600060009"
    "6576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249"
    "c1b571a280280004e57a3bcf"
)
RFC5769_2_2 = bytes.fromhex(
    "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563"
    "746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f9"
    "2af9ba53f06be7d780280004c07d4c96"
)
RFC5769_2_4 = bytes.fromhex(
    "000100602112a44278ad3433c6ad72c029da412e00060012e3839ee38388e383"
    "aae38383e382afe382b900000015001c662f2f3439396b39353464364f4c3334"
    "6f4c394653547679363473410014000b6578616d706c652e6f72670000080014"
    "f67024656dd64a3e02b8e0712e85c9a28ca89666"
)
RFC8489_B_1 = bytes.fromhex(
    "0001009c2112a44278ad3433c6ad72c029da412e001e00204a3cf38fef6992bd"
    "a952c6780417da0f24819415569e60b205c46e41407f1704001500296f624d61"
    "744a6f733241414143662f2f3439396b39353464364f4c33346f4c3946535476"
    "79363473410000000014000b6578616d706c652e6f726700001c0020e4686c8f"
    "0edeb59013e07090010a93efccbccc544c0a45d9f830aa6d6f735a01"
)
RFC8489_B1_CORRECTED = bytes.fromhex(
    "000100902112a44278ad3433c6ad72c029da412e001e00204a3cf38fef6992bd"
    "a952c6780417da0f24819415569e60b205c46e41407f1704001500296f624d61"
    "744a6f733241414143662f2f3439396b39353464364f4c33346f4c3946535476"
    "79363473410000000014000b6578616d706c652e6f726700001d000400020000"
    "001c0020b5c7bf005b6c52a21c51c5e892f81924136296cb927c43149309278c"
    "c6518e65"
)

# Three datagrams captured on 2026-12-12: coturn 4.6.1's answer to a bare
# Binding under --lt-cred-mech --secure-stun, the first Allocate of its
# turnutils_uclient, and this library's server's answer to a bare Binding.
# Their literals were printed out of the saved logs by a script.
COTURN_CHALLENGE = bytes.fromhex(
    "011100502112a442c8ea12ce5b87fca687fa2b9c0009001000000401556e6175"
    "74686f72697a656400150010353064353038636161663163653332610014000b"
    "6578616d706c652e6f72670080220014436f7475726e2d342e362e312027476f"
    "72737427"
)
COTURN_ALLOCATE = bytes.fromhex(
    "000300202112a44237022c109a3c8919c590a0120019000411000000000d0004"
    "000003090018000180000000802800042f929e75"
)
OUR_CHALLENGE = bytes.fromhex(
    "011100ac2112a442dc6c3cb826f61646f368f84d0009001300000401556e6175"
    "7468656e74696361746564000014000b6578616d706c652e6f72670000150073"
    "6f624d61744a6f73326741414141414141414141414c574d4266774141415141"
    "41414141414141414141414141414d656141674143414147705f4242615f6e6b"
    "42784a756f4b487467556a35525049486c7a56675242497857304a7170653872"
    "4679684b49626b70585f36426e56744d39384100800200080002000000010000"
)
# Three datagrams captured on 2026-12-13: coturn 4.6.1's turnutils_uclient
# asking, with -c, for an even relayed port alone; this library's server's
# success to it; and a ChannelBind of the same run.
OUR_EVEN_ALLOCATE = bytes.fromhex(
    "000300cc2112a442645bba3f39100622c22eca310019000411000000000d"
    "000400000309001800010000000000060005616c69636500000000150073"
    "6f624d61744a6f7332674141414141414141414141764945426677414141"
    "514141414141414141414141414141414f43794167414341414558686547"
    "5a4e4e4352322d39564f50477a566153387174456a4e7a716242302d3879"
    "64326b496e4a6c4d437335654a7446414241776b61784c4e77000014000b"
    "6578616d706c652e6f72670000080014dcdb05504b8be1f00a06df339b49"
    "96d3775afcdd802800040dcc0c8f"
)
OUR_EVEN_SUCCESS = bytes.fromhex(
    "010300402112a442645bba3f39100622c22eca31001600080001fdd45e12"
    "a443002000080001c1a05e12a443000d000400000309000800145923c8b0"
    "b7de61e3d40f500700a920061a6e926b80280004b44c6fc2"
)
COTURN_CHANNEL_BIND = bytes.fromhex(
    "000900c82112a442eaaa05b90739771ef2edadc9000c00046fc400000012"
    "00080001b4715e12a44300060005616c696365000000001500736f624d61"
    "744a6f733267414141414141414141414176494542667741414151414141"
    "4141414141414141414141414c707341674143414145306a563752723357"
    "385a6f63552d35374d66456746335a386c4661514f7971746b764547765f"
    "744c6543666b486b6237324f6e73312d336e614d77000014000b6578616d"
    "706c652e6f726700000800142dc48cf925411aefd83368edaf16a327116d"
    "21538028000471d9bb72"
)


def _pack(type_, attrs, cookie=MAGIC):
    """A STUN message with these attributes, as Section 14 pads them. For the
    shapes of check() alone: a writer of this wire belongs to a peer, not to
    a reader."""
    body = b"".join(
        struct.pack(">HH", kind, len(value)) + value + b"\0" * (-len(value) % 4) for kind, value in attrs
    )
    return struct.pack(">HHI", type_, len(body), cookie) + b"\x11" * 12 + body


def _error(code, reason):
    """The value of an ERROR-CODE attribute (Section 14.8): two reserved
    bytes, the class and the number of the code, and its reason phrase."""
    return struct.pack(">BBBB", 0, 0, code // 100, code % 100) + reason


def _refused_by(function, argument, words):
    """function(argument) must raise WireError, and say `words`."""
    try:
        function(argument)
    except WireError as error:
        assert words in str(error), f"{words!r} is not in {str(error)!r}"
        return
    raise AssertionError(f"{function.__name__} accepted what it must refuse: {argument!r}")


def _refused(datagram, words):
    """read() must raise WireError, and say `words`."""
    return _refused_by(read, datagram, words)


def check():
    """Holds the reader to the vectors and to the shapes; returns how many
    claims it found true. Raises AssertionError at the first that is not."""
    claims = 0

    def that(condition, what):
        nonlocal claims
        assert condition, what
        claims += 1

    # RFC 5769, Section 2.1: FINGERPRINT follows MESSAGE-INTEGRITY, so an
    # attribute stepped wrongly shows here as a type that is not 0x8028.
    # (ICE-CONTROLLED is 0x8029: the first draft of this list said 0x0029,
    # from memory, and the reader was the side that was right.)
    request = read(RFC5769_2_1)
    that((request.class_name, request.method_name) == ("request", "Binding"), "5769 2.1: class and method")
    that(request.txn == bytes.fromhex("b7e7a701bc34d686fa87dfae"), "5769 2.1: transaction id")
    that([a.kind for a in request.attrs] == [SOFTWARE, 0x0024, 0x8029, USERNAME, MESSAGE_INTEGRITY, FINGERPRINT],
         "5769 2.1: the attributes in order")
    that(request.text(SOFTWARE) == "STUN test client", "5769 2.1: SOFTWARE")
    that(request.text(USERNAME) == "evtj:h6vY", "5769 2.1: USERNAME")
    that(request.value(MESSAGE_INTEGRITY) == bytes.fromhex("9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2"),
         "5769 2.1: MESSAGE-INTEGRITY")
    that(request.error_code() is None, "5769 2.1: no ERROR-CODE")

    # RFC 5769, Section 2.2: a success response.
    success = read(RFC5769_2_2)
    that((success.class_name, success.method_name) == ("success", "Binding"), "5769 2.2: class and method")
    that([a.kind for a in success.attrs] == [SOFTWARE, XOR_MAPPED_ADDRESS, MESSAGE_INTEGRITY, FINGERPRINT],
         "5769 2.2: the attributes in order")
    that(success.text(SOFTWARE) == "test vector", "5769 2.2: SOFTWARE")
    that(success.value(XOR_MAPPED_ADDRESS) == bytes.fromhex("0001a147e112a643"), "5769 2.2: XOR-MAPPED-ADDRESS")
    that(success.address(XOR_MAPPED_ADDRESS) == ("192.0.2.1", 32853), "5769 2.2: the mapped address, 192.0.2.1 port 32853")
    that(success.address(XOR_RELAYED_ADDRESS) is None, "14.2: no XOR-RELAYED-ADDRESS in a Binding success")

    # RFC 5769, Section 2.4: long-term credentials under MD5.
    long_term = read(RFC5769_2_4)
    that([a.kind for a in long_term.attrs] == [USERNAME, NONCE, REALM, MESSAGE_INTEGRITY], "5769 2.4: the attributes")
    that(long_term.text(NONCE) == "f//499k954d6OL34oL9FSTvy64sA", "5769 2.4: NONCE")
    that(long_term.text(REALM) == "example.org", "5769 2.4: REALM")
    that(long_term.value(USERNAME) == bytes.fromhex("e3839ee38388e383aae38383e382afe382b9"), "5769 2.4: USERNAME")
    that(long_term.value(MESSAGE_INTEGRITY) == bytes.fromhex("f67024656dd64a3e02b8e0712e85c9a28ca89666"),
         "5769 2.4: MESSAGE-INTEGRITY")

    # RFC 8489, Appendix B.1 as printed: the length counts the header, and
    # the datagram is 20 bytes shorter than it says.
    _refused(RFC8489_B_1, "the header says 156 bytes, the datagram has 136")
    # ... and as erratum EID 6268 corrected it.
    corrected = read(RFC8489_B1_CORRECTED)
    that((corrected.class_name, corrected.method_name) == ("request", "Binding"), "8489 B.1: class and method")
    that([a.kind for a in corrected.attrs] == [USERHASH, NONCE, REALM, PASSWORD_ALGORITHM, MESSAGE_INTEGRITY_SHA256],
         "8489 B.1: the attributes in order")
    that(corrected.text(NONCE) == "obMatJos2AAACf//499k954d6OL34oL9FSTvy64sA", "8489 B.1: NONCE")
    that(corrected.value(USERHASH) == bytes.fromhex("4a3cf38fef6992bda952c6780417da0f24819415569e60b205c46e41407f1704"),
         "8489 B.1: USERHASH")
    that(corrected.password_algorithm() == SHA256, "8489 B.1: PASSWORD-ALGORITHM")
    that(corrected.value(MESSAGE_INTEGRITY_SHA256) == bytes.fromhex(
        "b5c7bf005b6c52a21c51c5e892f81924136296cb927c43149309278cc6518e65"), "8489 B.1: MESSAGE-INTEGRITY-SHA256")

    # Section 9.2: the nonce cookie is nine characters and the base64 of
    # 24 STUN Security Feature bits, bit 0 the most significant; Section
    # 18.1: bit 0 is Password algorithms. B.1's cookie holds 2, as its four
    # characters say, and sets no bit this reader knows. This library's
    # sets bit 0 alone, which is what a challenge with a list needs.
    that(corrected.value(NONCE).startswith(COOKIE), "9.2: B.1's NONCE starts with the nonce cookie")
    that(corrected.nonce_features() == 2, "9.2: B.1's STUN Security Feature bits")
    that(not corrected.nonce_announces_password_algorithms(), "18.1: B.1's cookie does not set bit 0")
    ours = read(OUR_CHALLENGE)
    that((ours.class_name, ours.method_name, ours.error_code()) == ("error", "Binding", 401),
         "a captured challenge of this library's server: a Binding error 401")
    that((ours.text(REALM), ours.password_algorithms()) == ("example.org", [(SHA256, b""), (MD5, b"")]),
         "a captured challenge of this library's server: REALM and PASSWORD-ALGORITHMS")
    that(ours.nonce_features() == PASSWORD_ALGORITHMS_BIT and ours.nonce_announces_password_algorithms(),
         "9.2: this library's cookie sets bit 0 alone")
    coturn = read(COTURN_CHALLENGE)
    that([a.kind for a in coturn.attrs] == [ERROR_CODE, NONCE, REALM, SOFTWARE],
         "a captured challenge of coturn: the attributes in order")
    that((coturn.error_code(), coturn.text(REALM)) == (401, "example.org"),
         "a captured challenge of coturn: 401 for example.org")
    that(coturn.value(SOFTWARE).startswith(b"Coturn-"), "18.3: SOFTWARE in coturn's challenge")
    that(coturn.nonce_features() is None and coturn.password_algorithms() is None,
         "a captured challenge of coturn: no cookie and no list")

    # RFC 8656, Section 7.2: a request with EVEN-PORT and R clear is given a
    # relayed address on an even port; a RESERVATION-TOKEN comes only with a
    # reservation. Captured: coturn's client with -c asking for one, and this
    # library's server's success to it.
    even = read(OUR_EVEN_ALLOCATE)
    that((even.class_name, even.method_name) == ("request", "Allocate") and even.value(EVEN_PORT) == b"\x00",
         "8656 18.7: EVEN-PORT with R clear, in an Allocate of coturn's client")
    granted = read(OUR_EVEN_SUCCESS)
    that((granted.class_name, granted.method_name, granted.txn == even.txn) == ("success", "Allocate", True),
         "a captured success of this library's server: an Allocate, answering that request")
    that(granted.address(XOR_RELAYED_ADDRESS) == ("127.0.0.1", 56518), "7.2: the relayed address, on an even port")
    that(granted.address(XOR_MAPPED_ADDRESS) == ("127.0.0.1", 57522), "a captured success of this library's server: the client's address")
    that([a.kind for a in granted.attrs] == [XOR_RELAYED_ADDRESS, XOR_MAPPED_ADDRESS, LIFETIME, MESSAGE_INTEGRITY, FINGERPRINT]
         and granted.value(LIFETIME) == even.value(LIFETIME),
         "7.2: the relayed address, the lifetime and the client's address in the success, and no token")

    # RFC 8656, Section 18.1: CHANNEL-NUMBER is the number, then two bytes
    # that are ignored. Section 18.3: XOR-PEER-ADDRESS is encoded as
    # XOR-MAPPED-ADDRESS is.
    bind = read(COTURN_CHANNEL_BIND)
    that((bind.class_name, bind.method_name) == ("request", "ChannelBind") and bind.channel_number() == 0x6FC4,
         "18.1: CHANNEL-NUMBER, in a ChannelBind of coturn's client")
    that(bind.address(XOR_PEER_ADDRESS) == ("127.0.0.1", 38243), "18.3: XOR-PEER-ADDRESS, in that ChannelBind")
    that(granted.channel_number() is None, "18.1: no CHANNEL-NUMBER in an Allocate success")

    # RFC 8656, Section 18: the TURN attribute types, in an Allocate of
    # coturn's client. Section 18.8: REQUESTED-TRANSPORT is the protocol and
    # three bytes of RFFU, and only code point 17 is allowed. Section 18.7:
    # EVEN-PORT is one byte whose first bit, R, asks for a reservation.
    allocate = read(COTURN_ALLOCATE)
    that((allocate.class_name, allocate.method_name) == ("request", "Allocate"),
         "a captured Allocate of coturn's client: class and method")
    that([a.kind for a in allocate.attrs] == [REQUESTED_TRANSPORT, LIFETIME, EVEN_PORT, FINGERPRINT],
         "a captured Allocate of coturn's client: the attributes in order")
    that(allocate.value(REQUESTED_TRANSPORT) == b"\x11\0\0\0", "8656 18.8: REQUESTED-TRANSPORT is 17")
    that(allocate.value(EVEN_PORT) == b"\x80", "8656 18.7: EVEN-PORT with R set")

    # Appendix A's two directions agree for every method and class there are.
    for method in range(0x1000):
        for cls in range(4):
            type_ = type_of(method, cls)
            assert type_ & 0xC000 == 0 and method_of(type_) == method and class_of(type_) == cls, (method, cls)
    claims += 1
    that(type_of(BINDING, 3) == 0x0111 and type_of(CREATE_PERMISSION, 2) == 0x0108 and type_of(SEND, 1) == 0x0016,
         "Appendix A: the types of three known messages")

    # Section 14.8: ERROR-CODE is the class and the number of the code after
    # two reserved bytes, then the reason phrase. The number is a binary
    # count, not two decimal digits: coturn's 438 travels as the byte 38.
    # (The first draft of this shape typed 0x38 for it; the reader read 456,
    # which is what that byte says, and was the side that was right.)
    stale = read(_pack(type_of(BINDING, 3), [(ERROR_CODE, _error(438, b"Stale nonce\0"))]))
    that(stale.error_code() == 438, "14.8: ERROR-CODE 438")
    that(read(_pack(type_of(ALLOCATE, 3), [(ERROR_CODE, _error(401, b"Unauthorized"))])).error_code() == 401,
         "14.8: ERROR-CODE 401")
    that(read(_pack(type_of(ALLOCATE, 3), [(ERROR_CODE, _error(486, b"Allocation Quota Reached"))])).error_code() == 486,
         "14.8: ERROR-CODE 486")

    # Section 14.11: each entry is an algorithm, the length of its
    # parameters and the parameters, padded like an attribute.
    listed = read(_pack(type_of(BINDING, 3), [
        (PASSWORD_ALGORITHMS, bytes.fromhex("00010000" "0002000301020300" "00020004ffffffff")),
        (PASSWORD_ALGORITHM, bytes.fromhex("00020000")),
    ]))
    that(listed.password_algorithms() == [(MD5, b""), (SHA256, b"\x01\x02\x03"), (SHA256, b"\xff\xff\xff\xff")],
         "14.11: PASSWORD-ALGORITHMS")
    that(listed.password_algorithm() == SHA256, "14.12: PASSWORD-ALGORITHM")

    # What the reader refuses, each with its reason.
    _refused(b"\x00" * 19, "not a STUN message: 19 bytes")
    _refused(RFC5769_2_1[:100], "the header says 88 bytes, the datagram has 80")
    _refused(RFC5769_2_1 + b"\0", "1 bytes after the message")
    _refused(_pack(type_of(BINDING, 0), [], cookie=0), "no magic cookie")
    _refused(bytes.fromhex("6000") + b"\0" * 18, "the two most significant bits are set")
    # A message whose only attribute header says 100 bytes; one whose body
    # ends inside an attribute header.
    _refused(
        struct.pack(">HHI", type_of(BINDING, 3), 4, MAGIC) + b"\x11" * 12 + bytes.fromhex("00090064"),
        "attribute 0x0009 is longer than the message",
    )
    _refused(struct.pack(">HHI", type_of(BINDING, 3), 2, MAGIC) + b"\x11" * 12 + b"\0\2",
             "an attribute header cut short at 20")
    _refused(_pack(type_of(BINDING, 3), [(PASSWORD_ALGORITHMS, bytes.fromhex("00010007"))]),
             "PASSWORD-ALGORITHMS: parameters longer than the attribute")
    # An XOR address of another family, or cut short, and a CHANNEL-NUMBER
    # that is not four bytes: read as nothing, never as an address or a number.
    _refused_by(xored_address, bytes.fromhex("0002a147e112a643"), "not an IPv4 XOR address")
    _refused_by(xored_address, bytes.fromhex("0001a147e112"), "not an IPv4 XOR address")
    _refused_by(Message.channel_number, Message(0, CHANNEL_BIND, b"", [Attr(CHANNEL_NUMBER, b"\x6f\xc4")]),
                "CHANNEL-NUMBER is 2 bytes, 4 wanted")

    # RFC 8656, Section 12.4: a channel number, a length and the data.
    # (Shorter than a STUN header, so the reader must not ask for 20 bytes
    # before it looks at the channel number: the first draft did.)
    data = read(bytes.fromhex("40000003cafeba"))
    that(isinstance(data, ChannelData) and (data.number, data.data) == (0x4000, bytes.fromhex("cafeba")),
         "8656 12.4: ChannelData")
    that(isinstance(read(bytes.fromhex("4fff0000")), ChannelData), "8656 12.4: ChannelData of length zero")
    _refused(bytes.fromhex("40000005cafe"), "ChannelData says 5 bytes")
    return claims


if __name__ == "__main__":
    print(f"stun_wire: {check()} claims true")
