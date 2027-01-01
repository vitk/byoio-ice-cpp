// byoio::ice — connectivity check message building/parsing (RFC 8445 §7)
// and role-conflict resolution (§7.3.1.1).
//
// ICE connectivity checks are plain STUN Binding requests/responses
// (RFC 8445 §7.1) carrying a few extra attributes; unlike TURN, ICE doesn't
// need a separate message format. This header only builds and parses those
// messages and decides what a role conflict means — it is not a stateful
// transaction (no retransmission timers, no retry loop, no correlation
// table). Driving many of these concurrently across a checklist, with
// pacing, is IceAgent's job (agent.hpp); the retransmission of one check is
// CheckClientTransaction's (check_transaction.hpp).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"

namespace byoio::ice {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::to_span;
using byoio::core::TransportAddress;

// RFC 8445 short-term ICE credentials for one side (ufrag/pwd exchanged out
// of band, e.g. in SDP per RFC 8839 §5.4). One pair per ICE session, shared
// across all of that side's candidates.
struct IceCredentials {
    std::string ufrag;
    std::string pwd;
};

// RFC 8445 §7.2.2 `Forming Credentials`: USERNAME = `<peer-ufrag>:<local-ufrag>`.
[[nodiscard]] inline std::string check_username(std::string_view peer_ufrag,
                                                std::string_view local_ufrag) {
    return std::string{peer_ufrag} + ":" + std::string{local_ufrag};
}

// Build an outbound connectivity check (RFC 8445 §7.2): a STUN Binding
// request carrying USERNAME, PRIORITY, the role attribute + tiebreaker, and
// optionally USE-CANDIDATE (regular nomination), with MESSAGE-INTEGRITY
// keyed by the *peer's* password — per §7.2.2 the peer verifies the request
// against its own password, so the requester must sign with that same value.
// Per §7.2.4, "the FINGERPRINT mechanism MUST be used for connectivity
// checks"; it's appended last, after MESSAGE-INTEGRITY.
template <class CP>
[[nodiscard]] result<Bytes, Error> build_check_request(const byoio::stun::TxnId& txn_id,
                                                       const std::string& local_ufrag,
                                                       const IceCredentials& peer,
                                                       std::uint32_t priority, IceRole role,
                                                       std::uint64_t tiebreaker, bool use_candidate,
                                                       const CP& crypto) {
    using namespace byoio::stun;
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn_id;
    m.attrs.push_back(Attr{kAttrUsername, TextAttr{check_username(peer.ufrag, local_ufrag)}});
    m.attrs.push_back(Attr{kAttrPriority, Priority{priority}});
    if (role == IceRole::Controlling) {
        m.attrs.push_back(Attr{kAttrIceControlling, IceControlling{tiebreaker}});
    } else {
        m.attrs.push_back(Attr{kAttrIceControlled, IceControlled{tiebreaker}});
    }
    if (use_candidate) m.attrs.push_back(Attr{kAttrUseCandidate, UseCandidate{}});
    auto encoded_r = encode(m);
    if (!encoded_r) return encoded_r.error();
    Bytes encoded = std::move(encoded_r.value());
    if (auto r = add_message_integrity(encoded, to_span(short_term_key(peer.pwd)), crypto); !r) {
        return r.error();
    }
    if (auto r = add_fingerprint(encoded, crypto); !r) return r.error();
    return encoded;
}

// One inbound connectivity check, parsed and authenticated (RFC 8445
// §7.3.1): USERNAME must equal `<local-ufrag>:<peer-ufrag>` and
// MESSAGE-INTEGRITY must verify against *this* agent's own password (the
// requester signs with what it believes is this agent's password).
struct InboundCheck {
    byoio::stun::TxnId txn_id{};
    std::uint32_t priority = 0;
    bool use_candidate = false;
    std::optional<std::uint64_t> peer_controlling_tiebreaker;  // ICE-CONTROLLING, if present
    std::optional<std::uint64_t> peer_controlled_tiebreaker;   // ICE-CONTROLLED, if present
    // Whether the request carried PRIORITY. RFC 8445 §7.3.1.3 takes a
    // learned candidate's priority from it; a request without one has none
    // to report, and `priority` is then 0 by default rather than by the
    // peer's choosing. Last, so that aggregate initialization in terms of
    // the earlier fields keeps working.
    bool has_priority = false;
};

// Parse and authenticate an inbound STUN Binding request as a connectivity
// check. `peer_ufrag` is the single remote ufrag for this ICE session
// (known from signaling, not discovered from the packet). Returns an error
// if it isn't a Binding request, USERNAME doesn't match, or
// MESSAGE-INTEGRITY fails to verify against `local.pwd`.
//
// A request with neither role attribute is accepted. RFC 8445 §7.3.1.1 has
// the agent "examine the Binding request for either the ICE-CONTROLLING or
// ICE-CONTROLLED attribute" and says what to do about each only when it is
// present; §7.1.3, which has the sender include one, binds the sender. A
// role conflict needs an attribute to act on, and none is signalled.
template <class CP>
[[nodiscard]] result<InboundCheck, Error> parse_inbound_check(ByteSpan datagram,
                                                              const IceCredentials& local,
                                                              const std::string& peer_ufrag,
                                                              const CP& crypto) {
    using namespace byoio::stun;
    auto decoded = decode(datagram);
    if (!decoded) return decoded.error();
    const auto& m = decoded.value();
    if (m.method != kMethodBinding || m.cls != MsgClass::Request) {
        return Error{ErrorCategory::Invalid, 0, "not a Binding request"};
    }
    // RFC 8445 §7.3: the responder side of a check "MUST utilize the
    // FINGERPRINT mechanism" -- a datagram without a valid FINGERPRINT is
    // not a connectivity check (RFC 7983 demux safety net) and is dropped.
    {
        auto fp = verify_fingerprint(datagram, crypto);
        if (!fp) return Error{ErrorCategory::Parse, 0, "FINGERPRINT missing"};
        if (!fp.value()) return Error{ErrorCategory::Auth, 0, "FINGERPRINT mismatch"};
    }
    // The sender puts the *recipient's* ufrag first, then its own (§7.2.2);
    // from this (the recipient's) side, that's our own ufrag first, then the
    // peer's -- the mirror image of what build_check_request() sends.
    const std::string expected_username = check_username(local.ufrag, peer_ufrag);
    bool username_ok = false;
    InboundCheck out;
    out.txn_id = m.txn_id;
    for (const auto& a : m.attrs) {
        if (a.type == kAttrUsername) {
            if (const auto* t = std::get_if<TextAttr>(&a.value)) {
                username_ok = (t->s == expected_username);
            }
        } else if (a.type == kAttrPriority) {
            if (const auto* p = std::get_if<Priority>(&a.value)) {
                out.priority = p->value;
                out.has_priority = true;
            }
        } else if (a.type == kAttrUseCandidate) {
            out.use_candidate = true;
        } else if (a.type == kAttrIceControlling) {
            if (const auto* c = std::get_if<IceControlling>(&a.value)) {
                out.peer_controlling_tiebreaker = c->tiebreaker;
            }
        } else if (a.type == kAttrIceControlled) {
            if (const auto* c = std::get_if<IceControlled>(&a.value)) {
                out.peer_controlled_tiebreaker = c->tiebreaker;
            }
        }
    }
    if (!username_ok) return Error{ErrorCategory::Auth, 0, "USERNAME mismatch"};
    auto ok = verify_message_integrity(datagram, to_span(short_term_key(local.pwd)), crypto);
    if (!ok) return ok.error();
    if (!ok.value()) return Error{ErrorCategory::Auth, 0, "MESSAGE-INTEGRITY mismatch"};
    return out;
}

// Build a successful connectivity-check response (RFC 8445 §7.3.1.2):
// XOR-MAPPED-ADDRESS = the requester's observed address, MESSAGE-INTEGRITY
// keyed by *this* agent's own password — the same key the request was
// verified with, as §7.3.1 requires. Per §7.3, the agent "MUST utilize the
// FINGERPRINT mechanism" for the response too.
template <class CP>
[[nodiscard]] result<Bytes, Error> build_check_success_response(const byoio::stun::TxnId& txn_id,
                                                                const TransportAddress& mapped,
                                                                const std::string& local_pwd,
                                                                const CP& crypto) {
    using namespace byoio::stun;
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Success;
    m.txn_id = txn_id;
    m.attrs.push_back(Attr{kAttrXorMappedAddress, XorMappedAddr{mapped}});
    auto encoded_r = encode(m);
    if (!encoded_r) return encoded_r.error();
    Bytes encoded = std::move(encoded_r.value());
    if (auto r = add_message_integrity(encoded, to_span(short_term_key(local_pwd)), crypto); !r) {
        return r.error();
    }
    if (auto r = add_fingerprint(encoded, crypto); !r) return r.error();
    return encoded;
}

// Build a connectivity-check error response (RFC 8445 §7.3.1), signed with
// the same key the (still-valid) request's MESSAGE-INTEGRITY was verified
// with, and FINGERPRINT per §7.3's blanket requirement on all responses.
template <class CP>
[[nodiscard]] result<Bytes, Error> build_check_error_response(const byoio::stun::TxnId& txn_id,
                                                              std::uint16_t code,
                                                              std::string_view reason,
                                                              const std::string& local_pwd,
                                                              const CP& crypto) {
    using namespace byoio::stun;
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Error;
    m.txn_id = txn_id;
    m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{code, std::string{reason}}});
    auto encoded_r = encode(m);
    if (!encoded_r) return encoded_r.error();
    Bytes encoded = std::move(encoded_r.value());
    if (auto r = add_message_integrity(encoded, to_span(short_term_key(local_pwd)), crypto); !r) {
        return r.error();
    }
    if (auto r = add_fingerprint(encoded, crypto); !r) return r.error();
    return encoded;
}

// Build a 420 (Unknown Attribute) response to a connectivity-check request
// that carried unknown comprehension-required attributes (RFC 8489 §6.3.1):
// the error code, and an UNKNOWN-ATTRIBUTES attribute listing them. Signed as
// build_check_error_response() signs, and with FINGERPRINT.
template <class CP>
[[nodiscard]] result<Bytes, Error> build_check_unknown_attributes_response(
    const byoio::stun::TxnId& txn_id, const std::vector<std::uint16_t>& types,
    const std::string& local_pwd, const CP& crypto) {
    using namespace byoio::stun;
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Error;
    m.txn_id = txn_id;
    m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{420, "Unknown Attribute"}});
    m.attrs.push_back(Attr{kAttrUnknownAttributes, UnknownAttrs{types}});
    auto encoded_r = encode(m);
    if (!encoded_r) return encoded_r.error();
    Bytes encoded = std::move(encoded_r.value());
    if (auto r = add_message_integrity(encoded, to_span(short_term_key(local_pwd)), crypto); !r) {
        return r.error();
    }
    if (auto r = add_fingerprint(encoded, crypto); !r) return r.error();
    return encoded;
}

// Build a 487 Role Conflict error response (RFC 8445 §7.3.1.1).
template <class CP>
[[nodiscard]] result<Bytes, Error> build_role_conflict_response(const byoio::stun::TxnId& txn_id,
                                                                const std::string& local_pwd,
                                                                const CP& crypto) {
    return build_check_error_response(txn_id, byoio::stun::kErrRoleConflict, "Role Conflict",
                                      local_pwd, crypto);
}

// ---- Role conflict resolution (RFC 8445 §7.3.1.1) ----

enum class RoleConflictOutcome {
    NoConflict,  // peer's role attribute agrees with (or is absent vs.) ours
    SwitchToControlled,
    SwitchToControlling,
    Reply487,  // keep our role; tell the peer to switch instead
};

// Resolve a role conflict signalled by an inbound check's role attribute:
// whichever side has the larger tiebreaker keeps (or takes) the controlling
// role; the other side switches to controlled.
[[nodiscard]] inline RoleConflictOutcome resolve_role_conflict(IceRole local_role,
                                                               std::uint64_t local_tiebreaker,
                                                               const InboundCheck& check) {
    if (local_role == IceRole::Controlling && check.peer_controlling_tiebreaker) {
        return local_tiebreaker >= *check.peer_controlling_tiebreaker
                   ? RoleConflictOutcome::Reply487
                   : RoleConflictOutcome::SwitchToControlled;
    }
    if (local_role == IceRole::Controlled && check.peer_controlled_tiebreaker) {
        return local_tiebreaker >= *check.peer_controlled_tiebreaker
                   ? RoleConflictOutcome::SwitchToControlling
                   : RoleConflictOutcome::Reply487;
    }
    return RoleConflictOutcome::NoConflict;
}

}  // namespace byoio::ice
