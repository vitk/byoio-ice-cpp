# RFC Conformance Matrix — byoio-ice-cpp

A checklist of protocol coverage against the implemented RFCs, per milestone.
"Covered" means the behavior is implemented in the sans-IO core and exercised by
unit/integration tests; gaps are noted explicitly.

## RFC 8489 — STUN (Session Traversal Utilities for NAT)

| Feature | Section | Status | Milestone |
| --- | --- | --- | --- |
| 20-byte header, magic cookie, txn-id (96 bits) | §5 | covered | M1 |
| Message-type encode/decode (method × class, App. A parity) | §5 | covered | M1 |
| MAPPED-ADDRESS / XOR-MAPPED-ADDRESS (v4 + v6) | §14.1–14.2 | covered | M1 |
| USERNAME, REALM, NONCE, SOFTWARE, ALTERNATE-SERVER, ALTERNATE-DOMAIN | §14 | covered | M1 |
| ERROR-CODE (300/400/401/420/438/500/508), UNKNOWN-ATTRIBUTES; ERROR-CODE range-validated (class 3-6, number 0-99 on decode; 300-699 on encode) | §14.8, §14.13 | covered | M1 |
| MESSAGE-INTEGRITY (HMAC-SHA1), length-clamp subtlety | §9.2.3/§14.5 | covered | M1 |
| MESSAGE-INTEGRITY-SHA256 (16..32 B, multiple of 4), FINGERPRINT (CRC-32 ⊕ 0x5354554E) | §14.5–14.7 | covered | M1 |
| USERHASH, PASSWORD-ALGORITHMS, PASSWORD-ALGORITHM | §14.3–14.12 | covered; a PASSWORD-ALGORITHM value holds the parameters its length announces and at most their padding after them | M1 |
| Short-term credentials (key = OpaqueString(password)) | §9.1.1 | covered: the key is the password's bytes as given. Nothing in this library applies OpaqueString (RFC 8265); the caller supplies username, realm and password already normalised, for the long-term key too | M1 |
| Long-term credentials (bounded 401/438 challenges, source-bound expiring server nonces, base64url-encoded to fit §14.10's <128-character NONCE budget) | §9.2/§14.10 | covered: the challenge flow under MD5 and under SHA-256, in both clients and both servers; the MD5 flow against coturn 4.6.1 in both roles ([interoperability](#interoperability-with-coturn)), and the SHA-256 flow against a peer scripted from the RFC ([below](#the-password-algorithms-against-a-scripted-peer)) | M1, M13 |
| Password algorithms: every 401 and 438 lists PASSWORD-ALGORITHMS; a request echoes the list and names PASSWORD-ALGORITHM, and its key is taken under that algorithm (one the policy keeps, or one derived from its password); a request naming neither attribute is processed as MD5; a list that is not the one the nonce was issued with is a 400 | §9.2.4, §18.5.1 | covered: `CredentialPolicy::password_algorithms()` lists MD5 alone by default, which is all a policy returning H(A1) from `long_term_key()` can serve, and both when `stored_long_term_key()` is overridden to keep a key under each algorithm (RFC 8489 §18.5.1 defines both as plain hashes), or `long_term_password()` is overridden; an algorithm no key can be derived under is a 401. Against coturn 4.6.1, which has none: a request naming neither attribute is processed as MD5 and answered under MESSAGE-INTEGRITY ([interoperability](#interoperability-with-coturn)). Against a peer scripted from the RFC, which has them: both clients' requests under SHA-256 are verified by the peer's own HMAC, the peer's own request is verified by both servers, the list check is exercised from outside, and each server's signed answer verifies under that HMAC ([below](#the-password-algorithms-against-a-scripted-peer)) | M13 |
| The response's integrity attribute: MESSAGE-INTEGRITY-SHA256 once the request named an algorithm, MESSAGE-INTEGRITY when it named neither | §9.2.4 | covered by the STUN server and the TURN server, the TURN Allocate's deferred responses included; each server's success response, read by a scripted peer's own HMAC ([below](#the-password-algorithms-against-a-scripted-peer)) | M13 |
| RFC 5769 test vectors decoded + re-encoded byte-exact | — | covered | M1 |
| RFC 8489 Appendix B.1 long-term-auth vector (erratum EID 6268 corrected) | App. B | covered | M1 |
| Retransmission policy (RTO 500ms, Rc=7 requests, Rm=16 final-wait multiplier, timeout at 39.5s) | §6.2.1 | covered | M2 |
| StunClientTransaction: success/error/401-reauth/300-alternate/timeout | §6 | covered | M2 |
| Client verifies FINGERPRINT on responses when the request used the extension (absent/corrupt → silently discarded) | §6.3/§7 | covered | — |
| Shared response-validation pipeline (`stun/validate.hpp`) used by StunClientTransaction, TurnClient and CheckClientTransaction: class/method checks, FINGERPRINT, §9.2.5 re-authentication with the unsigned-401/438 exemption, the long-term unsigned-Success discard, the long-term unsigned-400 discard, MESSAGE-INTEGRITY-SHA256 only once the request named a password algorithm, and the discard of a response whose nonce announces algorithms it does not list | §6.3/§9.2.5 | covered | — |
| "If all the responses received are discarded … MUST signal that the integrity protection was violated": all three clients report an Auth-category violation at the transaction's terminal timeout (reliable TURN fails immediately, as before); every sequence of answers, ticks and a failed connection on the TURN client holds both ways of it, on each transport (`turn_client_interleave_tests.cpp`) | §9.2.5 | covered | — |
| "If the response is an error response with an error code of 400 (Bad Request) and does not contain either the MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute, then the response MUST be discarded, as if it were never received": the two long-term clients, StunClientTransaction and TurnClient, discard it, the request signed or not, on UDP and on a reliable transport; the retransmissions go on and the transaction ends in a timeout, the outcome the section's note names. It used to be taken as a response that failed its integrity check, and reported as one. A 400 that carries an integrity attribute is judged by it, as before. ICE's checks go by RFC 8489 §9.1.4, which has no such clause, and keep signalling the violation | §9.2.5 | covered | — |
| Encoders reject attribute values / message bodies over 65535 bytes and ChannelData over 65535 bytes (`result` error instead of a silently wrapped 16-bit length field); STUN and TURN share one frame writer; the integrity/fingerprint append helpers enforce the same bound (encode → sign → fingerprint fails clean at the boundary) | §5/§14 | covered | — |
| StunServerAgent: Binding, 40s txn-id cache (retransmission idempotency; size-capped, unauthenticated error responses uncached per §6.3.1's state-holding warning); per-instance injectable clock | §6.3.1 | covered | M2 |
| Server 420 on unknown comprehension-required attrs in a request (scanned *after* authentication per §6.3), which the response lists in UNKNOWN-ATTRIBUTES -- STUN and TURN servers alike; 400 unknown method. The ICE agent answers an inbound check carrying one the same way, once the check is authenticated and before its own processing: a 420 with the list, signed with the password the check was verified with, and nothing else done; the same to a check of the session before a restart. What is understood is `is_understood_attr()`, and an attribute after MESSAGE-INTEGRITY is ignored (§9) | §6.3/§6.3.1 | covered | M2 |
| An indication carrying an unknown comprehension-required attribute is discarded: `TurnClient` delivers no Data indication carrying one, and `TurnServerAgent` relays no Send indication carrying one; the STUN server acts on no indication at all. What is understood is `is_understood_attr()`, as for a response, and an attribute after MESSAGE-INTEGRITY is ignored (§9) | §6.3.2 | covered | — |
| A success or an error response carrying an unknown comprehension-required attribute is discarded and the transaction fails: the three clients (`StunClientTransaction`, `TurnClient`, `ice::CheckClientTransaction`) by one gate, `check_response()`. The request is retransmitted and the transaction fails at give-up, by a plain timeout, as after any response it cannot use. What is understood is one table, `is_understood_attr()`: every attribute the library names, and RFC 5780's PADDING, which a Binding response may carry; an attribute after MESSAGE-INTEGRITY is ignored (§9), as by the decoders | §6.3.3/§6.3.4 | covered | — |
| An address attribute that names a family no decoder of this library knows (neither 0x01 nor 0x02) is ignored in a response, as §6.3.3 has the client do: it is left out of the decoded message, and what follows is what follows a response without the attribute. `StunClientTransaction` ends the transaction at once with an Error naming the cause, and reports a 300 naming such an alternate server with no alternate; `TurnClient` does not apply an Allocate whose relayed or mapped address is one, and fails it at once; `ice::CheckClientTransaction` succeeds with no mapped address. A request or an indication carrying such an address does not decode, as before. An unexpected but supported family is decoded and used (a MAY) | §6.3.3 | covered: the two decoders in `tests/stun_tests.cpp`, and each client in `tests/stun_client_tests.cpp`, `tests/turn_client_tests.cpp` and `tests/ice_check_transaction_tests.cpp` | — |
| SOFTWARE is sent by nothing here: §6.3.1.1 has that "the server SHOULD add a SOFTWARE attribute to the message", and §6.1 the same of a request. Neither `StunServerAgent` nor `TurnServerAgent` adds one to a response, and none of the three clients adds one to a request; the attribute is encoded and decoded as any other (the row of §14). Left as it is; §16.1.2 has implementers make its use configurable, and nothing here does | §6.3.1.1, §6.1, §16.1.2 | not covered | — |
| `stun:`/`stuns:` URI parsing (RFC 7064), default ports 3478/5349 | §8 | covered | M2.5 |
| Sans-IO DnsResolver interface + StunDiscovery machine | §8 | covered | M2.5 |
| Bid-down prevention (the nonce cookie; refuse downgrade) | §9.2.1 | covered: every NONCE starts with the cookie, which announces password algorithms exactly when a list is offered and is under the nonce's MAC; a client does not retry a challenge whose nonce announces the feature without the list. coturn's own client brings such a nonce back as it came ([interoperability](#interoperability-with-coturn)); both clients here leave a 401 and a 438 like it unanswered ([below](#the-password-algorithms-against-a-scripted-peer)) | M13 |
| A client that is offered algorithms: it echoes the list as it came, names the first on it that it supports, and signs every request after that with MESSAGE-INTEGRITY-SHA256 only; a list with nothing it can derive a key for is not retried; a response signed with MESSAGE-INTEGRITY after that is discarded | §9.2.5 | covered by `StunClientTransaction` and `TurnClient`; a 438 that lists nothing keeps what was negotiated when its nonce announces nothing, and is not retried when its nonce announces the feature (Bid-down prevention, above). The first request names nothing (§9.2.3.1). Against a foreign server, three lists, a 438 and two refusals ([below](#the-password-algorithms-against-a-scripted-peer)) | M13 |
| Username anonymity: USERHASH in a request, and the cookie's second bit | §9.2.3, §14.4, §18.1 | not covered: both servers require USERNAME and both clients send it; the bit is never set. `userhash()` is in `stun/auth.hpp`, called by tests only | — |
| DNS SRV discovery (`_stun._udp`/`_stuns._tcp`) | §8 | interface only (adapter implements) | M2.5 |

## RFC 8656 — TURN (Traversal Using Relays around NAT)

| Feature | Section | Status | Milestone |
| --- | --- | --- | --- |
| TURN message codec (STUN-formatted; TurnAttr/TurnAttrValue) | §2 | covered | M2.5 |
| CHANNEL-NUMBER, LIFETIME, XOR-PEER-ADDRESS, DATA, XOR-RELAYED-ADDRESS | §18 | covered | M2.5 |
| REQUESTED-TRANSPORT, REQUESTED-ADDRESS-FAMILY, EVEN-PORT, DONT-FRAGMENT, RESERVATION-TOKEN | §18 | covered | M2.5 |
| CONNECTION-ID (RFC 6062), ADDITIONAL-ADDRESS-FAMILY, ADDRESS-ERROR-CODE, ICMP | §18 | covered | M2.5 |
| ChannelData framing (0x4000–0x4FFF, 4-byte header, 4-byte padding); five-minute rebinding quarantine after a channel binding expires (same number→different peer and vice versa rejected; exact re-pair = refresh) | §12.2/§12.4 | covered; elapsed quarantine records are reclaimed on timer drives, `ChannelBind` checks, and allocation close; on a TCP or TLS stream a frame in the reserved channel range 0x5000–0xFFFF is dropped by its padded length and the stream goes on (§12.6); in a datagram, bytes after the payload and its padding are ignored (§12.5) | M2.5 |
| TurnClient: Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data, a `Refresh` command with a lifetime of zero taken as the `Delete` command (§8.1); method-aware terminal recovery (failed Allocate → Idle, failed/timed-out Delete → Allocated, or → Closed after the server has said the allocation is over, reliable integrity failure → Idle) | §7–§12 | covered | M3 |
| Client treats 437 as allocation-gone: a Delete answered by 437 succeeds (§8.3); another request's 437 closes the allocation, and with a Delete in flight fails that request and leaves the end to the Delete (§5); terminal Allocate errors return to Idle | §5/§8.2/§8.3 | covered: the failure is said for the request it answered -- a `PermissionError` for a CreatePermission, an `Error` for any other request -- with its peer and the server's reason, and the close after the Delete's own failure says which said the allocation was over, the first of a Refresh granted no lifetime and a 437 to another request; a success for a pending CreatePermission or ChannelBind after the 437 is not applied and is said for its request, naming the cause. Before, a 437 to another request while a Delete was in flight reported the Delete complete, and the Delete's own reply had no event. Every sequence of such answers, ticks and a failed connection, with a Refresh, a CreatePermission, a ChannelBind and a Delete in flight together, on a datagram transport and on a reliable one, is held against invariants by `turn_client_interleave_tests.cpp`, which `tools/turn_interleave_control.py` proves can fail | — |
| Long-term auth retry on 401/438; 300 Try Alternate | §5/§7.4 | partial: challenge retries bounded; 401 requires credential change, a 438 is retried whatever realm it carries; 300 restores reusable Allocate state and names its server through `TurnClient::alternate_server()` (RFC 8489 §10), and answering a request on a live allocation is that request's failure, a `PermissionError` for a CreatePermission and an `Error` for any other request, each naming the request; automatic alternate-server retry remains absent. The password algorithms a listed challenge offers are negotiated (RFC 8489 §9.2) | M3, M13 |
| A 438 is retried with the NONCE it carries, whatever REALM it carries: under that realm and that nonce, with a key derived from that realm, as a 401 with a new realm is; the retries stay bounded | §9.2.5 | covered by `StunClientTransaction` and `TurnClient`, which have the client "MUST retry the request, using the new NONCE attribute supplied in the 438 (Stale Nonce) response": the retry's REALM and NONCE are the 438's, its integrity verifies under the key derived from the new realm and not under the old one, and the response that completes the transaction is judged under the new key. Before, a 438 with another realm was refused as a repeated challenge | — |
| Permission (300s) / channel (600s) / allocation refresh+expiry timers | §8/§9/§12 | covered on client and server; client emits resource-expiry events and rejects expired ChannelData | M3 |
| Send indications omit integrity; present zero-length DATA relays an empty UDP datagram | §11.1/§11.2 | covered | — |
| Receiving a Data indication: it carries XOR-PEER-ADDRESS, and the client checks that it believes there is an active permission for the peer, discarding it otherwise | §11.4 | covered: one without XOR-PEER-ADDRESS is discarded; so is one for a peer no permission was installed for or whose CreatePermission is still in flight, one whose permission's lifetime is past, before any timer drive reports it, one on an allocation the server has said is over, and every one once the allocation has closed, whatever ended it; the permission is the address's, every port of it; and while a Delete is in flight, the server not having said the allocation is over, data for a permitted peer is delivered (`tests/turn_client_inbound_tests.cpp`, and invariant O of `tests/turn_client_interleave_tests.cpp`). Before, a Data indication was delivered for any peer it named, whenever it arrived | M3 |
| Receiving a Data indication: it carries a DATA attribute or an ICMP attribute, and one with an ICMP attribute is an error signalled to the application | §11.4, §11.6 | covered: an indication carrying neither is discarded, a DATA attribute of zero bytes being delivered as an empty datagram; one carrying an ICMP attribute is said as a `PeerIcmp` event, with the peer and the attribute's type, code and Error Data, under the same check for an active permission as data (§11.6), the peer named with port 0 as a server names one it has no port for; an indication with both attributes is that event, and its data is not delivered (`tests/turn_client_inbound_tests.cpp`, invariant P of `tests/turn_client_interleave_tests.cpp`, and end to end through `TurnServerAgent` in `tests/netsim_turn_tests.cpp`). Before, one carrying neither or an ICMP attribute was delivered as an empty datagram, and the ICMP error was not signalled | — |
| Receiving a ChannelData message: one on a channel not bound, or expired, is discarded, and the client discards one with no active permission for the peer | §12.6 | covered: the RECOMMENDED check is made as the Data indication's is. A binding lives twice as long as the permission it was bound under, and on the far side of that permission's expiry the channel's data is not delivered. Before, only the binding was looked at | M3 |
| TurnServerAgent: relay-action model (ServerAction/ServerEvent); per-instance injectable clock | §7.2/§8.2/§10.2/§11.2/§12.2/§12.6 | covered | M4 |
| Allocate deferred until relay socket bound (RelaySocketBound — operation-token correlation is mandatory; untokenized callbacks rejected); deferred responses echo FINGERPRINT when the request used it; overlapping tuple requests rejected, pending binds count toward quota | §7 | covered | M4 |
| Response cache and in-flight suppression isolated by source and transaction ID | RFC 8489 §6.3.1 | covered | M4 |
| CreatePermission installs a permission for every XOR-PEER-ADDRESS in the request; any family mismatch rejects the whole request with 443 | §10.2 | covered | — |
| Pending Allocate whose relay bind never reports back expires with 508 after one retransmission window instead of 437-locking the 5-tuple | §6/§7.2 | covered | — |
| Error codes 401/437/440/441/442/443/486/508 | §19 | covered | M4 |
| Allocate required transport/attribute combinations; ChannelBind conflicts; Refresh address-family validation | §7.2/§8.2/§12.2 | covered | — |
| Allocate/Refresh lifetime floor and maximum; zero Refresh deletes allocation | §7.2/§8.2 | covered | — |
| Allocation quota (per *authenticated* username per §7.2 step 10's SHOULD; anonymous mode — no credential policy — shares one bucket, since an unverified USERNAME must not mint buckets; plus a global capacity limit as defense in depth); 437 Allocation Mismatch (5-tuple reuse) | §6/§7.2 | covered | M4 |
| Allocation username continuity; another authenticated user receives 441 without modifying allocation state | §5 | covered | M4 |
| Peer→client relay: permission-gated first (§11.3), then ChannelData when bound, else Data indication | §11/§12 | covered | M4 |
| ICMP error relay, the server's side (Data indication + ICMP attr); the client's receiving of it is in the rows of §11.4 and §11.6 above | §11.5/§18.13 | covered | M4 |
| Allocation/permission/channel expiry → FreeRelaySocket | §6/§9/§12 | covered | M4 |
| EVEN-PORT (an even relayed port; with the R bit, a reserved pair) | §7.1/§7.2/§18.7 | partial: an Allocate with EVEN-PORT and R = 0 is answered a success whose XOR-RELAYED-ADDRESS is on an even port. The `AllocateRelaySocket` action carries `even_port`; the adapter binds again while the system hands it an odd port, and a socket it reports on an odd port is released and the request refused with 508. The R bit, which asks for a reserved pair and a token back, is refused with 508. This library's client sends EVEN-PORT when its command asks (`even_port`, the R bit by `reserve_pair`), reports the RESERVATION-TOKEN of a success, says in the `Allocated` event when a success gave an odd port to EVEN-PORT or no token to the R bit, and refuses before the wire the combinations §7.1 rules out; against this server an even port is granted, and against coturn 4.6.1 an even port is granted and a reserved pair brings the port above by its token ([interoperability](#interoperability-with-coturn)). Against coturn's own client: with `-c` it asks for an even port by a coin of its own, and each such Allocate is granted on one; without `-c` it asks for the R bit, and is refused | — |
| DONT-FRAGMENT (DF bit on relayed Send) | §7.2/§11.1/§11.2 | covered: a non-DF-capable server (default; opt-in via `set_df_supported`) treats DONT-FRAGMENT as unknown comprehension-required on Allocate -- 420, with DONT-FRAGMENT in the response's UNKNOWN-ATTRIBUTES list -- and discards DF Send indications; when enabled, `ServerAction::SendToPeer` carries `df` | — |
| RESERVATION-TOKEN (even-port pair reservation) | §7.1/§7.2/§18.10 | partial: codec parses; the client sends a token in an Allocate, with no EVEN-PORT or REQUESTED-ADDRESS-FAMILY beside it, and reports the one a success brings (against coturn 4.6.1 the port one above is granted by it); the server honours no token and rejects one with 508 | — |
| Receiving an Allocate success, the client's side: the address families of what was granted | §7.3 | partial: the `Allocated` event names a relayed address of another family than the one REQUESTED-ADDRESS-FAMILY asked for, or than IPv4 when none was, the family an ordinary Allocate is for (`other_address_family`); an allocation a RESERVATION-TOKEN asked for is not judged. Whether the families of `relayed` and `srflx` are ones the application can handle is its own to judge, as is deleting an allocation it cannot use, with a `TurnClientCmd` of kind `Delete` through `handle_write()` (§8.1); ADDRESS-ERROR-CODE is never read, the client asking for one family at a time | — |
| Receiving an Allocate success, what it must carry: XOR-RELAYED-ADDRESS, XOR-MAPPED-ADDRESS and a LIFETIME that is more than zero | §7.2; RFC 8489 §6.3.3 | covered: a success without one of them is not applied -- no `Allocated`, nothing kept, the client Idle, and an `Error` of category `Parse` names the attribute that is missing, as the STUN client fails a Binding success without XOR-MAPPED-ADDRESS; the coturn driver's P13 holds the client to this on a real socket, against a peer made to leave the attribute out. The server may hold the allocation until its lifetime runs out, and an Allocate from the same transport address is answered 437 until then; the client sends no Delete for it | — |
| Receiving a Refresh success: the time-to-expiry value of the response | §8.3 | covered: a Refresh success without LIFETIME fails the refresh with an `Error`, and the allocation keeps the deadline it had; one with LIFETIME zero reports no renewal and closes the allocation at once (§8.2 has the success carry the timer's current value), a `Delete` in flight being left to report the end by its own outcome: no timer tick ends the allocation before that outcome and its deadline wakes nothing, a grant to another pending Refresh, or a success for a pending `CreatePermission` or `ChannelBind`, is not applied (an `Error`, or a `PermissionError` with the peer, says so and names the cause), and a `Delete` that fails or gives up closes the allocation after its `Error`; the Delete's own success needs no LIFETIME | — |
| 403 Forbidden (access control / allocation rejection) | §19 | partial: client surfaces a received 403 (with REASON-PHRASE) as an Error event; server has no policy mechanism to generate it | — |
| Source-bound nonce validation / one-hour expiry (438 generation and renewal) | RFC 8489 §9.2.4 / RFC 8656 §5 | covered: the nonce starts with the RFC 8489 §9.2 cookie and remembers the password algorithms it was issued with; a token an earlier release issued is stale. A coturn server's 438 to a stale Refresh, and a coturn client's retry of this server's 438, are in the [interoperability](#interoperability-with-coturn) table | M13 |
| IPv4↔IPv6 packet translation | §13 | not covered | — |
| Dual-address-family allocations (ADDITIONAL-ADDRESS-FAMILY) | §7.1/§18.11 | not supported: invalid combinations rejected with 400; otherwise 508 | — |
| TURN client/server traffic over TCP/TLS with UDP allocations | §3.1/§12.6; RFC 8489 §6.2.2 | covered in netsim and optional Boost.Asio real-socket/coturn tests: reliable deadlines, incremental framing, TLS 1.2/1.3, UDP relay lifecycle; no production TCP driver or TCP NAT model | stream tests |
| RFC 6062 TCP allocations (Connect/ConnectionBind/ConnectionAttempt) | — | codec parses; state machine not covered | — |

## Interoperability with coturn

Until this check, every foreign response the tests held had been built with
this library's own encoders. `tests/run_coturn_auth.py` -- ctest
`byoio_coturn_auth_interop`, built with `BYOIO_BUILD_ASIO_TESTS=ON` and run
in CI's coturn job -- talks to coturn 4.6.1 now, a private process on a free
loopback port that it starts and stops itself; the system's service is never
touched. The user is `alice`, the realm `example.org` and the password
`secret` on both sides. Two programs on the library do the talking,
`tests/interop_auth/auth_client.cpp` and `auth_server.cpp`. They write every
datagram that crosses a socket as hex, and the driver reads the wire with
`tests/interop_auth/stun_wire.py`, a reader written from RFC 8489 and
RFC 8656 that shares nothing with the library's decoder: what a program says
of itself is never the proof.

The reader is an instrument, so it is checked before it is trusted, and the
driver runs that check first. It holds on the test vectors of RFC 5769
Sections 2.1, 2.2 and 2.4 and RFC 8489 Appendix B.1 (as erratum EID 6268
corrected it), on six datagrams captured from coturn 4.6.1 and from this
library's server, and on shapes built from the RFC's sections; twenty-six
broken copies of it are each noticed by that check.

| What is verified | How | Section |
| --- | --- | --- |
| A challenge with no nonce cookie and no PASSWORD-ALGORITHMS is answered with USERNAME, REALM, NONCE and MESSAGE-INTEGRITY alone, and the answer comes signed with MESSAGE-INTEGRITY | this library's Binding and TURN clients against a coturn server: Allocate, CreatePermission, Refresh and Delete included | §9.2.5, §14.5 |
| A request under a stale nonce is answered 438 with a new NONCE, one retry follows, and it succeeds | this library's Refresh, and a Binding started from the nonce a former transaction was given, each sent 2.5 s after that nonce was issued to a coturn started with `--stale-nonce=1` | §9.2.4 |
| A challenge whose nonce carries the cookie and that lists PASSWORD-ALGORITHMS, SHA-256 first, is answered by a client that has no password algorithms: it brings the nonce back as it came, signs with MESSAGE-INTEGRITY, names neither password attribute, and is authenticated and answered under MESSAGE-INTEGRITY -- here 508, for the reserved pair of ports it asks for without `-c` | coturn's `turnutils_uclient` against this library's server, behind a policy that keeps a key under each algorithm and has no password | §9.2, §9.2.4 |
| A 438 that carries NONCE, REALM and the list is retried with the new nonce | the same client, after the server program moved its TURN agent's clock two hours past the first challenge | §9.2.4 |
| An Allocate success this server signs is accepted, and used: the client's Refresh, and its CreatePermission or ChannelBind, follow on the allocation, each carrying a nonce this server issued and answered | the same client with `-c`, against `auth_server.cpp`, whose relay sockets are real ones; it is run until five of its Allocates asked for an even port | §9.2.4, §8.2, §12.2 |
| An Allocate with EVEN-PORT and R = 0 is granted a relayed address on an even port, and one with no EVEN-PORT any port; the answer carries no RESERVATION-TOKEN | the XOR-RELAYED-ADDRESS of each of those successes, read off the wire: the client itself does not look at the port (below) | §7.2 |
| The same after a 438: the retry with the new nonce completes the allocation | the same client with `-c`, after the server program moved its TURN agent's clock two hours past the first challenge | §7.2, §9.2.4 |
| A ChannelBind is bound, or refused 400, by its channel number alone: the client picks numbers from 0x4000 through 0x7FFF, the range of RFC 5766, and RFC 8656 binds 0x4000 through 0x4FFF alone | every ChannelBind of those runs, each held to its own number; most runs of the client end at their first one, with its exit status 255 | §12.2 |
| The reader against this library itself: a challenge that lists SHA-256 first is answered under MESSAGE-INTEGRITY-SHA256 and so answered, and both ends wrote the same bytes | this library's client against its server | §9.2.4, §9.2.5 |
| This library's client asks for an even relayed port and is granted one: EVEN-PORT with R = 0 in the bare Allocate and in the retry, a success whose XOR-RELAYED-ADDRESS is on an even port and which carries no RESERVATION-TOKEN, and a client report that names that address | coturn as the TURN server (S8); this library's own server too, both ends writing the same bytes (S10) | §7.1, §7.2, §18.7 |
| The same with the R bit: a success with a token of eight bytes, and an Allocate from another socket carrying it -- and no EVEN-PORT or REQUESTED-ADDRESS-FAMILY -- granted the port one above | this library's client against coturn (S9) | §7.1, §7.2, §18.10 |
| This server, which provisions no reserved pair: the R bit and a RESERVATION-TOKEN are each answered 508 under MESSAGE-INTEGRITY-SHA256, and the client reports the error | this library's client against its server (S11) | §7.2, §7.4 |
| A relay socket of this library's server is kept on a port that is neither listening socket's and that no other relay holds: made to try to bind to each before a free port, each bind is refused, and it keeps another; and the TURN socket answers on after relays tried to bind to its port | this library's client against its server started with `--relay-tries=turn,stun,relay` (S12): the XOR-RELAYED-ADDRESS of two successes read off the wire, and the server's lines that say which ports it tried and could not bind, each naming the error by its value | §7.2 |

Each scenario was seen to fail under the change it guards: both clients made
to sign with MESSAGE-INTEGRITY-SHA256 where the challenge listed nothing,
both clients made not to retry on 438, both servers made to answer 400 to a
stale nonce, each server made to sign a response with the other attribute,
and, with `turnserver` hidden from `PATH`, a skip that CI's no-skips gate
refuses. Of the even port: the server made to refuse an even relayed port, or
not to tell its adapter that one was asked for, fails S6 and S7; made to
accept the R bit, it fails S4 and S5. An odd port granted is seen by a case
alone, since the adapter binds an even one whatever the server would say of
it; and an adapter made not to bind again fails S6 and S7 through the parity
the system hands out, eight times of eight in each when it was measured, and
never for certain. Of this library's client asking for an even port: made to
send no EVEN-PORT, or to send the R bit inverted, it fails S8, S9, S10 and
S11 -- S11 because it is then granted the port it should have been refused;
made to leave the token out of the Allocate, it fails S9 and S11; made not to
report the token, it fails S9, its report and the wire differing. Of the
relay's port (S12): the sockets bind exclusively (`byoio/transport`), and a
port that is taken is refused by `bind()` itself. Made not to make the tries,
the server says nothing of them, and S12 fails; with SO_REUSEADDR back on its
sockets, the header as it was before this change compiled under the server as
it is, a relay is kept on a listening socket's port, and S12 fails. Made to
name the error by the system's text, as it did until this change, the server
fails S12 on that line; made to name every refusal as another error, it fails
S12 naming that line. The
adapter of `examples/turn_echo.cpp` has the same loop, without the tries, and
the example's own run cannot force such a bind: a harness outside the tree,
which includes the example's source and preloads a `bind()` that makes every
relay ask for a port that is taken, passes its three cases, and made not to
take a refused bind for a failed attempt -- the exception left to escape, or
the refusal reported as a relay bound -- fails the two of them that force the
ask.

**What this does not verify:**

- **The SHA-256 side of Section 9.2, against another implementation.**
  coturn 4.6.1 has no password algorithms: its challenge lists none, and it
  reads MESSAGE-INTEGRITY alone. None was found in STUNTMAN, pion/stun or
  webrtc-rs/stun either, so what coturn verifies is the legacy peer, on both
  sides of this library. The next section checks that side against a peer
  scripted from the RFC instead, which is the weaker check.
- **A success response signed with MESSAGE-INTEGRITY-SHA256, as a third-party
  client sees it.** coturn's client accepts this server's signed Allocate
  success, but under MESSAGE-INTEGRITY (above): coturn 4.6.1 has no password
  algorithms and names neither. In the next section a scripted peer's own HMAC
  reads the SHA-256 signatures; a third party's is still wanted.
- **That the relayed port is even, as coturn's client sees it.** coturn's
  client does not look at the port it was relayed to (read in its 4.6.1
  source, `src/apps/uclient/startuclient.c`): the parity of the
  XOR-RELAYED-ADDRESS is read here by this library's own driver, with a reader
  checked against RFC 5769 Section 2.2 and a captured datagram. This library's
  own client reports the address it was relayed to (S8 to S10).
- **A 508 out of coturn, and a reserved pair out of this server.** coturn had
  an even port to give every time here, so this library's client meeting
  coturn's 508 was not seen; its own server's 508 it meets in S11. And this
  server provisions no reserved pair and honours no token, so in S9 this
  library's client is on one side of the exchange only.

## The password algorithms against a scripted peer

No third-party implementation of RFC 8489's password algorithms was found to
run this library against: not coturn 4.6.1 (above), and not STUNTMAN,
pion/stun or webrtc-rs/stun, which were read in their sources. So
PASSWORD-ALGORITHMS, PASSWORD-ALGORITHM and MESSAGE-INTEGRITY-SHA256 are
checked by a peer written from the RFC's text alone,
`tests/interop_auth/rfc8489_peer.py`: the standard library alone, and it
never reads this library's headers. As a server it verifies this library's
requests with its own HMAC and signs what this library's clients must verify;
as a client it writes what this library's servers must verify and reads this
library's signatures with its own HMAC. The same driver runs it
(`tests/run_coturn_auth.py`, scenarios P1 to P12), and in its P13 the same
peer stands for a server whose Allocate success lacks XOR-MAPPED-ADDRESS
(RFC 8656 §7.2), which this library's client refuses.

Its independence is partial, and this is the place that says so: the code
and the codec are its own, but the reader of the RFC is the same one who
wrote this library. A rule that both read the same wrong way is invisible to
it.

The peer is an instrument too, so it is proven on bytes nobody here chose
before it is pointed at the library, and the driver runs that check first.
Its writer rebuilds the messages of RFC 5769 Sections 2.1, 2.2 and 2.4 and
RFC 8489 Appendix B.1 (as erratum EID 6268 corrected it) byte for byte from
what those sections say is in them. Its verifier reads the same datagrams and
refuses them changed by one bit, cut short or signed under another key. Its
server verifies the two long-term requests among them, which nobody here
signed, and answers them as Section 9.2.4 says. And the peer's client talks
to the peer's server over a loopback socket. The check holds 56 claims, and
34 broken copies of the peer are each noticed by it.

| What is verified | How | Section |
| --- | --- | --- |
| A request after a challenge that lists SHA-256 first carries the list as it came, names SHA-256 and is signed with a MESSAGE-INTEGRITY-SHA256 that another HMAC verifies; the signed answer is accepted | this library's Binding and TURN clients against the foreign server; for TURN, Allocate, CreatePermission, Refresh and Delete each | §9.2.5, §14.6, §18.5.1 |
| The first algorithm supported on the list is the one named, under three lists | MD5 listed first: MD5 is named, and the request is signed with MESSAGE-INTEGRITY-SHA256 under the MD5 key. An algorithm no key can be derived under, listed first: it is passed over | §9.2.5, §9.2.2 |
| A 438 that carries NONCE, REALM and the list is retried under the new nonce with the list as it came, and the run goes on to its end | both clients: the foreign server answers their first authenticated request 438 | §9.2.4, §9.2.5 |
| A 438 whose nonce announces password algorithms and that carries no list is not retried; nor a 401 like it; nor a list with no algorithm a key can be derived under | both clients: one request reaches the server | §9.2.1, §9.2.5 |
| A success response signed with another password's key is discarded, the retransmissions go on, and the client ends reporting that integrity was violated | both clients, against a foreign server made to forge every answer | §9.2.5 |
| This server's challenge, answered by another writer, and its signed answers, read by another HMAC | a Binding, and an allocation: Allocate, CreatePermission and a Refresh that deletes, each answer verified by the foreign client | §9.2.4 |
| A list other than the one the nonce was issued with and an algorithm not on it are each a 400; a signature of another password is a 401 with a nonce and the list, nothing signed | the foreign client's requests sent wrong on purpose, to both servers. A 400 that carries an integrity attribute has to be one the peer verifies | §9.2.4, §14.8 |

Each scenario was seen to fail under the change it guards, on a copy of this
tree with the change built in: both clients made to sign with
MESSAGE-INTEGRITY where they named an algorithm, and both made to sign under
the MD5 key where they named SHA-256; both made to name the last algorithm
supported on the list, and both made to name the first listed, whether a key
can be derived under it or not; each client made to retry a challenge it
must not retry; the response check both clients share made to accept what
does not verify; authentication made to verify under the MD5 key whatever the
request names, and made to hand the servers that key as the one that
verified a request; the STUN server made to derive the MD5 key for its own
signature; authentication made not to compare the list with the one its
nonce was issued with, and to serve a request whose signature does not
verify; and the challenges made to carry no list. The eight changes of the
previous section were run again: each server made to sign a negotiated
response with the other attribute is now noticed by one scenario more, and
each client made not to retry on 438 by another.

**What this does not verify:**

- **A third party.** The peer was written by the same reader of the RFC as
  this library, and no third-party implementation of these attributes was
  found. The RFC's own test vectors are what tie both to the document.
- **Username anonymity.** USERHASH is in the peer's writer, on the bytes of
  Appendix B.1, and in no scenario: this library's cookie never announces it
  and its clients send USERNAME (the row above).

## RFC 7983 — Multiplexing (STUN/DTLS/SRTP/ZRTP/ChannelData)

| Feature | Status | Milestone |
| --- | --- | --- |
| `classify(first byte)` demux (Stun/ChannelData/Dtls/Srtp/Zrtp/Unknown) | covered | M1 |
| ChannelData demux (0x40–0x4F) vs STUN (first two bits 00 + magic cookie) | covered | M2.5 |

## RFC 7064 — STUN URI

| Feature | Status | Milestone |
| --- | --- | --- |
| `stun:` / `stuns:` scheme parsing, case-insensitive | covered | M2.5 |
| Default ports (3478 / 5349) | covered | M2.5 |
| IPv4 / bracketed IPv6 literal hosts | covered | M2.5 |

## RFC 8445 — ICE (Interactive Connectivity Establishment)

| Feature | Section | Status | Milestone |
| --- | --- | --- | --- |
| Candidate model (type/address/base/related-address/component/foundation) | §5.1.1 | covered | M6 |
| Priority formula (type pref × 2^24 + local pref × 2^8 + (256-component)); the range 1 to 2^31 − 1, which the SDP parser enforces | §5.1.2, §5.1.2.1 | covered | M6 |
| Foundation assignment (`FoundationTable`, keyed by type+base+server) | §5.1.1.3 | covered | M6 |
| Forming candidate pairs (component + address-family match) | §6.1.2.2 | covered | M6 |
| Pair priority formula (2^32·MIN(G,D) + 2·MAX(G,D) + tiebreak); a priority above 2^31 − 1 (a received check's PRIORITY attribute can still carry one) is taken as 2^31 − 1 | §6.1.2.3 | covered | M6 |
| Pruning redundant pairs (per-component shared local base + remote candidate, via `prune_pairs()` / `form_capped_pairs()`) | §6.1.2.4 | covered | M6 |
| Removing lower-priority pairs (`max_candidate_pairs`, default 100, distributed evenly across components; `max_candidates` per-side intake bound, default `max(256, max_candidate_pairs)`; bounded top-K extraction in `form_capped_pairs()` avoids materializing the full cross-product; both-lite pair counting and selection run before the cap and each configured component's selected pair is retained through it) | §6.1.2.5 | covered | M6/M8 |
| Redundant srflx candidates (mapping == base) eliminated at gather | §5.1.3 | covered | — |
| PRIORITY, USE-CANDIDATE, ICE-CONTROLLED, ICE-CONTROLLING STUN attributes | §7.1.1–§7.1.3 | covered | M7 |
| 487 Role Conflict error code | §16.2 | covered (via generic ERROR-CODE) | M7 |
| Tiebreaker: drawn at random when left at the 0 default (masked to [0, 2^63-1] by this library; the RFC asks only for "a random number"); explicit config wins | §16.1 | covered | — |
| Connectivity-check request/response building + parsing, short-term credentials (`peer-ufrag:local-ufrag`), FINGERPRINT sent and **verified on receipt** in both directions (mandatory per §7.2.4/§7.3; absent/corrupt → drop) | §7.1/§7.2.2/§7.2.4/§7.3 | covered | M7/M11d |
| Non-symmetric transport address (remote *and* local address, on active, consent and retired transactions) | §7.2.5.2.1 | deliberate deviation: the RFC has the pair set to Failed; here the response is discarded before it is integrity-checked, so an unauthenticated datagram cannot fail a pair. A pair whose responses are all non-symmetric fails when its transaction times out, and a symmetric response that arrives later is still accepted | M7 |
| `CheckClientTransaction`: per-pair check with retransmission (reuses `RetxPolicy`/`RetxState`) | §7.2 | covered | M7 |
| Checklist initial state computation (frozen algorithm, foundation grouping) | §6.1.2.6 | covered; the comparison is `is_above_in_foundation()`, the one RFC 8838 §12 uses too | M8 |
| Ordinary check selection (the highest-priority `Waiting` pair, the lowest component ID when two share a priority; then per-foundation unfreezing: a foundation's next Frozen pair only once no pair of that foundation is Waiting/In-Progress) + triggered-check queue | §6.1.4.2/§7.2.5.4 | covered | M8 |
| Success-triggered unfreezing of same-foundation pairs | §7.2.5.3.3 | covered (within one checklist; cross-checklist propagation is the caller's job — see `unfreeze_foundation()`) | M8 |
| `IceAgent`: Ta pacing, per-pair check dispatch | §6.1.4.2/§14.2 | covered | M8 |
| Server-side inbound check processing (validate, respond); a check with an unknown comprehension-required attribute is answered 420 with the list, and nothing else is done with it (RFC 8489 §6.3.1) | §7.3.1 | covered | M8 |
| Peer-reflexive candidate learning (unrecognized source → new remote candidate + pair) | §7.3.1.3/§7.3.1.4 | covered | M8 |
| Role conflict detection + repair (tiebreaker comparison, role switch, re-trigger; 487 repair switches to the opposite of the *request's* role attribute and re-randomizes the tiebreaker; a switch to Controlling kicks nomination for already-valid pairs so glare repair cannot deadlock) | §7.3.1.1/§7.2.5.1 | covered | M7 (message-level) / M8 (agent wiring) |
| Regular nomination (controlling side nominates the best valid pair per component); a failed nomination is terminal per §7.2.5.3.4 — the pair leaves the valid list, is set Failed, and the *checklist* is latched Failed (both roles: sent nominations and USE-CANDIDATE-triggered checks alike; no fallback nomination or retry) | §7.2.5.3.4/§8.1.1 | covered | M8 |
| Updating nominated flag on the controlled side | §7.3.1.5 | covered | M8 |
| Concluding ICE / updating states (abandon non-nominated Waiting/Frozen pairs) | §8.1.2 | covered | M8 |
| Checklist state (Running/Completed/Failed) | §6.1.2.1/§8 | covered | M8 |
| Multi-stream sessions (multiple checklists, cross-checklist foundation coordination) | §6.1.2.6/§7.2.5.3.3 | not covered: one `IceAgent` runs exactly one checklist; running multiple streams means running multiple `IceAgent`s and manually propagating `unfreeze_foundation()` | — |
| ICE-lite mode: `lite` forces the Controlled role regardless of the configured default; host-only candidates, no generated checks (§2.5), accepted USE-CANDIDATE constructs the valid nominated pair directly (§7.3.2). Requires `IceAgentConfig::lite` | §2.5/§6.2/§7.3.2 | covered | M10 |
| ICE-lite: reply 487 instead of switching to Controlling on a role-conflict instruction | §6.2 (defensive) | covered | M10 |
| Both-lite: each side selects from the candidate exchange at Start and concludes with no STUN exchanged. `peer_is_lite` must be set on BOTH peers. With one pair per component both roles complete (the selection is identical; nothing to reconcile). Pairs are counted and selected over all formed pairs before `max_candidate_pairs` is applied, and each configured component's selected pair is retained through the cap at both Start and `peer_updated_candidates()`, so a cap does not turn several pairs into one or change which pair is selected. Trickle is rejected (candidates after Start would never re-select). With several pairs in a component the Controlling side selects at Start by the longest shared prefix of a pair's two addresses within each address family (RFC 6724 Section 2.2, counted over the whole address, since a candidate carries no prefix length; Rule 9 of its Section 6 compares within one address family), then by the pair priority, then by the two addresses sorted (when both families have pairs, each family's winner is chosen first and the two are compared by priority and sorted addresses): each term reads the same from either end. Its Nominated events name the candidates of the updated list, which the application sends over its signaling; the session stays Running, with no event and no wake-up, until the application reports how that exchange went: `updated_candidates_completed()` and Completed follows, or `updated_candidates_failed()` and the session ends in Failed. A report names its exchange by the id `pending_updated_exchange()` gave, and a list the peer's ufrag of the session it was signalled under, so that a list or a report of a session before a restart is refused (RFC 8445 §9). The Controlled side stays Running, with no event and no wake-up, until the application relays the list in `peer_updated_candidates()`; it pairs again with the list alone, selects the mirror of the Controlling side's pair, and completes. A list that leaves a component without a pair ends in Failed. What remains: the list travels by the application's signaling (the library publishes and accepts it, and sends nothing) and no timer is kept on the exchange, a timeout on the signaling being the application's own; and the rest of RFC 6724 is not applied, since an agent has neither its policy table nor routing information | RFC 8445 §6.2/§8.2 | covered | — |
| ICE restart (fresh ufrag/pwd, full state reset) | §9/§12.1 | covered via `restart_ice()`, opt-in call: checklist and candidates are reset; role and tiebreaker are kept, as §9 leaves them. While the new checklist runs, §12.1 keeps the previous selected pair in service: consent freshness continues on it (RFC 7675 §5.1) until a new pair is nominated for its component, its consent is lost, or the restart fails (a `ConsentLost` before `Failed`), and the caller may keep sending on the last `Nominated` pair until then. A check signed with the previous session's credentials is answered while the restart runs and dropped once it has concluded, on either outcome; with consent freshness on, it is answered only on a previous pair whose consent has not run out | M10 |
| mDNS-obfuscated host candidates | `draft-ietf-mmusic-mdns-ice-candidates-03` (an Internet-Draft that expired without becoming an RFC; RFC 8828 is often cited for this and defines no mechanism) | covered: `CandidateGatherer`'s `mdns` opt-in assigns a random `<uuid>.local` name (a version 4 UUID string, §3.1.1 step 3) per host candidate and emits a `RegisterMdnsName` request for the adapter; `parse_candidate_attribute()`'s `allow_mdns` parameter accepts an unresolved `.local` remote candidate (resolving it is the application's job, via an `MdnsResolver`) | M11c |
| Candidate gathering: host (`InterfaceEnumerator`), server-reflexive (`StunClientTransaction`), relay (`TurnClient`) composed by a new `CandidateGatherer` | §5.1.1 (Full ICE) | covered: `CandidateGatherer` is decoupled from `IceAgent` -- the application drains `GatheredCandidate`s and feeds them into `add_local_candidate()`/`local_candidates_done()` itself, pairing naturally with a trickle-enabled agent | M11a/M11b |
| Aggressive nomination | §8.1.1 (RFC 5245 legacy, not RFC 8445) | not applicable: RFC 8445 §8.1.1 explicitly deprecates this RFC 5245 behavior ("there is no longer a need for aggressive nomination") and requires a controlling agent to nominate at most one pair per component without an ICE restart; implementing it would mean deliberately adding non-conformant legacy behavior, so it's intentionally not implemented | — |

## RFC 8838 — Trickle ICE

| Feature | Section | Status | Milestone |
| --- | --- | --- | --- |
| Empty Checklist (a checklist that starts with zero pairs) | §2 | covered: `Checklist::state()` reports Running, not Failed, for zero pairs | M9 |
| Local peer-reflexive discovery and mapped valid pairs from check responses | RFC 8445 §7.2.5.3.1–2 | covered; succeeded slots provide an integrated valid-list representation | — |
| Configurable candidate-pair cap (100 default) | RFC 8445 §6.1.2.5 | covered per agent; multi-stream aggregate budgeting remains the caller's responsibility | — |
| Foundation equality ignores base/server ports | RFC 8445 §5.1.1.3 | covered for UDP candidates | — |
| Post-`Start()` candidate addition + incremental pairing | §10 | covered, opt-in via `IceAgentConfig::trickle`; uses bounded pairing for the single-new-candidate case | M9 |
| State of a newly formed pair: `Waiting` if it is the topmost pair of its foundation or the foundation has a `Succeeded` pair (Rules 1 and 2), `Frozen` otherwise (Rule 3) | §12 | covered via `IceAgent::insert_trickled_pairs()`; Rule 1 is `is_above_in_foundation()`, the one §6.1.2.6 uses too | M9 |
| Pruning a newly formed pair redundant with an existing one | §10 | covered with a simplification: a pair that is Succeeded or InProgress is never displaced (its outcome/priority isn't renegotiated); otherwise the higher-priority pair's fields win | M9 |
| End-of-candidates indication (local + remote) gating Failed detection; no local candidate after a nomination | §13/§14 | covered via `local_candidates_done()`/`remote_candidates_done()`; Failed is only declared once both sides are done and nothing remains pending; a local candidate is refused from the first nomination on, on the controlled side too | M9 |
| Determining/discovering Trickle ICE support (ICE option token, half trickle) | §3/§16 | not covered: signaling-protocol concern, out of this library's scope | — |
| Candidate order preservation while trickling | §17 | not covered: candidates are processed in whatever order `handle_write()` receives them | — |

## RFC 7675 — STUN Usage for Consent Freshness

| Feature | Section | Status | Milestone |
| --- | --- | --- | --- |
| Periodic consent check on each component's nominated pair (plain Binding request, no USE-CANDIDATE) | §5.1 | covered, opt-in via `IceAgentConfig::consent` (ignored when `lite` is set, per §1) | M10 |
| Jittered interval (0.8x-1.2x a 5s default period) | §5.1 | covered; jitter uses a small deterministic PRNG seeded from the session tiebreaker rather than a cryptographic RNG (load-spreading, not security) | M10 |
| No period between checks under 4s | §5.1 | covered: the default period is 5s and every interval is at least 0.8 times the period; `Start()` refuses a period under 5s unless `IceAgentConfig::accelerated_clock` is set (a clock a test or a simulation advances by hand), and a period or timeout that is not positive or longer than half the clock's range; an interval is never shorter than one tick of the clock | — |
| Authenticated 403 Forbidden revokes consent immediately (unverifiable/spoofed 403s are discarded by response validation and revoke nothing) | §5.2 | covered | — |
| No retransmission per check (a fresh one is sent every interval regardless of outcome) | §5.1 | covered (`CheckClientTransaction` configured with `max_retrans = 0`) | M10 |
| 30s consent expiry -> cease transmission | §5.1 | covered as a `ConsentLost` event (default `consent_timeout` 30s; `Start()` refuses a longer one unless `IceAgentConfig::accelerated_clock` is set), reported at the deadline itself (`poll_timeout()` returns it), with the pair's outstanding consent check discarded and no consent request sent on the pair afterwards; this library doesn't itself carry media, so "cease transmission" is left to the application | M10 |
| Late response after expiry does not re-establish consent | §5.1 | covered: expiry is judged on the agent's clock before a response can refresh consent, whichever callback the adapter runs first at the deadline; `ConsentLost` latches per component | M10 |
| ICE-lite agents only answer, never generate consent checks | §1 | covered (consent is skipped whenever `lite` is set) | M10 |
| DiffServ treatment for consent traffic | §6 | not covered: this library doesn't set DSCP/traffic-class bits on outbound datagrams | — |
| ICE restart interaction | §5.1 | covered: consent freshness continues on the previous selected pair during a restart, under the previous session's credentials, until a new pair is nominated or consent is lost; an in-flight check is closed at the restart and the next goes out on schedule; a pair whose consent was lost before the restart is neither probed nor answered after it, and a check signed with the previous credentials is answered only on a previous pair whose consent has not run out on the agent's clock. When the restart fails, each component's previous pair's consent is ended with a `ConsentLost` naming the pair, before `Failed`; a component whose consent was already reported lost gets no second one | M10 |

## RFC 8839 §5.1 — SDP "candidate" attribute

| Feature | Status | Milestone |
| --- | --- | --- |
| `candidate-attribute` parsing/formatting (foundation, component, transport, priority, address, port, type) | covered (`parse_candidate_attribute()`/`format_candidate_attribute()`); refused: a priority outside 1 to 2^31 − 1, a foundation that is not 1 to 32 ice-chars | M9 |
| `raddr`/`rport` (related address) | covered | M9 |
| IPv4 literal connection-address | covered | M9 |
| IPv6 literal connection-address (`::` compression) | covered; no embedded IPv4 tail (e.g. `::ffff:192.0.2.1`) | M9 |
| FQDN / mDNS (`.local`) connection-address | covered (opt-in): `parse_candidate_attribute(s, allow_mdns=true)` accepts a `.local` name with no other dot unresolved (`Candidate::mdns_name`; mDNS candidates draft §3.2.1 step 1), rejected by default (`allow_mdns=false`, preserving M9 behavior). Non-`.local` FQDNs and names with more than one dot are still rejected either way; `raddr` is always a literal. The name's UUID shape (§3.1) is not checked on receipt: §3.2.2 leaves that to the agent resolving it, which is the application here | M11c |
| Non-UDP transport (TCP candidates, RFC 6544) | not covered: rejected (this library only gathers UDP) | — |
| Unknown extension attributes (`*(SP name SP value)` tail) | covered: accepted and ignored | M9 |
| `ice-ufrag`/`ice-pwd`/`ice-lite`/`ice-mismatch`/`ice-options` SDP attributes | not covered: these are bare tokens, not part of the candidate line, and need no dedicated parser | — |
| Full SDP document parsing (`m=`/`c=` lines, media sections) | not covered: out of scope, applications supply their own SDP layer | — |

## RFC 4787 — NAT Behavioral Requirements for Unicast UDP (simulated, M12)

| Feature | Section | Status | Milestone |
| --- | --- | --- | --- |
| Mapping behavior (Endpoint-Independent / Address-Dependent / Address-and-Port-Dependent) | §4.1 | covered (simulated): `byoio::netsim::NatBox` models all three as independently configurable | M12b |
| Filtering behavior (Endpoint-Independent / Address-Dependent / Address-and-Port-Dependent) | §5 | covered (simulated), independent of mapping behavior per the RFC's own axis separation | M12b |
| Port assignment (Preservation / no preservation / the non-conformant "port overloading") | §4.2.1 | covered (simulated), including a REQ-3-violating `PortOverloading` mode kept specifically to demonstrate the demux ambiguity it causes | M12b |
| Mapping refresh direction (outbound-only vs. outbound-and-inbound) | §4.3 | covered (simulated) | M12b |
| Hairpinning | §6 | covered (simulated): a packet addressed to one's own NAT's sibling internal host loops back internally only when enabled | M12b |
| RFC 3489's Full Cone / Restricted Cone / Port-Restricted Cone / Symmetric presets | — | covered: `NatPresets::{full_cone,restricted_cone,port_restricted_cone,symmetric}` as specific (mapping, filtering) combinations | M12b |

**Finding: the precise mechanism behind the classic symmetric-vs-symmetric ICE
failure.** It's commonly summarized as "the peer's connectivity check arrives at
an external port with no mapping at all." Tracing it precisely through
`byoio::netsim`'s two-stage inbound pipeline (mapping lookup, then filtering)
shows that's not quite right, and the distinction matters for correctly
modeling -- and correctly diagnosing in the wild -- why it fails:

- The destination peer's NAT mapping is typically *still live* when the first
  check arrives -- it's exactly the mapping its own STUN gathering request
  created, which hasn't expired. So the mapping-table lookup by external port
  (`NatBox::peek_internal()`) *succeeds*.
- What actually rejects the packet is the **filtering** decision
  (`NatBox::permits()`): because the *sender's own* NAT also has
  Address-and-Port-Dependent ("symmetric") mapping behavior, it assigns a
  *different* external (address, port) pair for this new destination than it
  used toward its own STUN server. The receiving peer's filtering table has
  only ever recorded destinations *it* sent to (its own STUN server), never
  this new sender address, so Address-and-Port-Dependent filtering rejects it.
- It is the **combination** -- the sender's mapping changes per destination,
  and the receiver's filtering demands an exact previously-seen match -- that
  breaks connectivity. Neither axis alone is sufficient: a symmetric-mapping
  NAT paired with Endpoint-Independent filtering (an unusual but
  RFC-4787-legal combination) would *not* exhibit this failure, since
  Endpoint-Independent filtering admits any sender once any mapping exists.
- A genuine "no mapping at all" rejection is also modeled and does occur (e.g.
  addressing a stale, expired, or entirely made-up port), but it is a
  different, rarer case than the one that actually defeats unassisted ICE
  between two real symmetric NATs.

This is why ICE's standard mitigation is a TURN relay rather than any cleverer
STUN-only technique: a relay's address isn't subject to either side's mapping
behavior at all. See
[`include/byoio/netsim/README.md`](../include/byoio/netsim/README.md)'s
"Finding: the precise symmetric-vs-symmetric mechanism" section and
`tests/netsim_nat_tests.cpp`'s `"the real symmetric-vs-symmetric mechanism..."`
test case for the full derivation and a machine-checked demonstration.

### M12c/M12d — protocol and full-ICE verification over the simulated fabric

| Feature | Status | Milestone |
| --- | --- | --- |
| `StunClientTransaction`/`StunServerAgent` srflx correctness under each NAT preset; NAT'd server with no forwarded mapping is unreachable | covered | M12c |
| `TurnClient`/`TurnServerAgent` relay candidate bypassing the client's own NAT mapping/filtering entirely (Symmetric-NAT client) | covered | M12c |
| Full `CandidateGatherer` + `IceAgent` convergence across the scenario matrix: no-NAT control, Full/Restricted/Port-Restricted Cone, same-LAN (never touches the NAT), hairpinning on/off, double-NAT/NAT444 chains, consent freshness keeping a short-binding-timeout mapping alive, port-assignment-independent srflx correctness, and convergence over a lossy/latent/reordering-prone path | covered | M12d |
| Symmetric-vs-symmetric NAT, no TURN: `IceAgent` reports `Failed`, not a false `Completed` or an unasserted timeout | covered | M12d |
| Symmetric-vs-symmetric NAT, rescued by TURN: `IceAgent` reports `Completed` via relayed candidates | covered | M12d |

**Relay candidate bases and adapter routing.**

- A gathered Relay candidate now has `base == address`, as required by
  RFC 8445 §4 ("Base"). Host and relay pairs therefore remain distinct during
  checklist pruning. A gatherer-to-agent regression verifies that both survive.
- `IceOutboundDatagram::local` identifies the relay address for a relay pair.
  An adapter must map that address to the appropriate TURN allocation and send
  checks through `TurnClient::SendTo`/`SendDataChannel`, then translate
  `DataFromPeer` back into ICE inbound datagrams. A plain `sendto()` adapter
  cannot bind/send from a server-owned relay address. `byoio::ice::RelayBridge`
  (`ice/relay_bridge.hpp`) is that translation as a reusable component;
  `tests/ice_relay_bridge_tests.cpp` covers it.
- The gatherer still uses its physical interface key to transport TURN messages;
  changing the candidate base does not install automatic relay forwarding or
  expose a production TURN allocation adapter.
- The TURN-rescue scenario in `tests/ice_nat_sim_tests.cpp` demonstrates the
  explicit `RelayPeer` bridge. Its manually constructed relay candidates now
  have the same base semantics as gathered relay candidates. Full traversal
  still depends on that adapter; the new gatherer-to-agent test covers retention,
  not automatic forwarding.

**Finding (fixed): repeated §7.3.1.4 re-triggers used to livelock slow paths.**

- `checklist.hpp`'s `trigger()`/`pop_triggered()` restart an already-
  `InProgress` pair's check with a fresh transaction whenever another copy
  of the peer's request arrives. The replacement used to *discard* the
  in-flight transaction, so over a path whose round trip exceeds the
  pacing interval (routing ICE checks through a TURN relay costs several
  schedule-then-deliver hops each way) each side kept restarting the
  other's attempt before any response could land -- observed as a pair
  stuck `InProgress` for the entire test deadline.
- `IceAgent` now retires the superseded transaction instead. That is what
  §7.3.1.4 says cancelling means: the agent "will not retransmit the
  Binding requests associated with the connectivity-check transaction, will
  not treat the lack of response to be a failure, but will wait the
  duration of the transaction timeout for a response". So retransmissions
  cease, a retired timeout fails nothing, and the response is still
  accepted until the transaction times out. A retired success makes the
  pair valid, and a retired *nomination's* success completes the nomination
  (the transaction's own USE-CANDIDATE flag attributes it), so slow relay
  paths converge at the default 50ms `ta` -- the TURN-rescue test no longer
  needs its old 1s pacing workaround.

## Optional / out of scope

| RFC | Feature | Status |
| --- | --- | --- |
| 5780 | NAT behavior discovery (CHANGE-REQUEST, RESPONSE-PORT, PADDING, OTHER-ADDRESS) | not covered (optional v1.2); of it, a PADDING attribute in a response is understood and ignored by the clients (§7.6, under RFC 8489 §6.3.3) |
| 7635 | OAuth / third-party authorization (ACCESS-TOKEN) | not covered (optional) |
| 6544 | ICE-TCP and pseudo-TCP candidates | not covered (out of scope; see plan) |
| 7982 | TRANSACTION_TRANSMIT_COUNTER | not covered (optional) |
| 6679 | ECN for ICE | not covered (optional) |
| 8016 | STUN mobility | not covered (optional) |
| 3489 | Legacy RFC 3489 backward-compat | not covered (non-goal) |
| — | Legacy pre-RFC8445 (Google/MSN) ICE variants | not covered (non-goal) |

## Hardening (M5)

| Feature | Status |
| --- | --- |
| libFuzzer targets: stun_decode, turn_decode, channel_data, turn_stream, stun_client_stateful, ice_agent_stateful, turn_server_stateful (7) | covered |
| AddressSanitizer + UndefinedBehaviorSanitizer build (`-DBYOIO_SANITIZERS=ON`) | covered |
| clang-tidy config + clean run | covered |
| Code coverage instrumentation + report (`-DBYOIO_COVERAGE=ON`, `byoio-coverage` target) | covered |
| CMake install + pkg-config (`byoio.pc`) | covered |
| Blocking-UDP transport adapter + loopback integration test | covered (M2) |
| coturn interop test (full TURN lifecycle against a real coturn server) | covered |
| coturn authentication interop (RFC 8489 §9.2 in both roles, the wire read by a reader written from the RFC; see [Interoperability with coturn](#interoperability-with-coturn)) | covered |
| a peer scripted from the RFC for the password algorithms (the same driver's scenarios P1 to P12, proven on the RFC's test vectors first; see [The password algorithms against a scripted peer](#the-password-algorithms-against-a-scripted-peer)) | covered |
| TURN echo loopback (full client+server stack, real relay adapter, no external server) | covered |

## Hardening (M11d)

| Feature | Status |
| --- | --- |
| ASan/UBSan pass over all M11 candidate-gathering/mDNS code | covered |
| `ice_echo` loopback integration (`CandidateGatherer` + two `IceAgent`s, real UDP, no external server) | covered |
| libnice interop test (`ice_nice_interop_test`, spawns libnice's `sdp-example` as a subprocess, exchanges RFC 8839 SDP, gathers real non-loopback host candidates on each side) | covered: skips (ctest exit 77) when libnice's `sdp-example` isn't found (`BYOIO_NICE_AGENT` env var to point at a built binary); verified to converge to `Completed` against a real libnice 0.1.21 build. Getting there surfaced a real conformance gap -- connectivity checks were missing the FINGERPRINT attribute mandated by §7.2.4/§7.3, which libnice's STUN agent silently required; fixed in `check.hpp` |
