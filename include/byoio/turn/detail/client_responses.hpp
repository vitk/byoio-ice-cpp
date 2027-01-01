// byoio::turn::detail — What the server sends back: responses, errors, data.
//
// Definitions of the private TurnClient members declared in byoio/turn/client.hpp
// that read what the server sends: success responses and the state they advance,
// error responses including the 401 and 438 challenge dances, and Data indications
// and ChannelData. client.hpp includes this header after the class definition;
// include that one, not this one.
#pragma once

#include "byoio/turn/client.hpp"

namespace byoio::turn {

// ---- Response handling (RFC 8656 §7.3-§7.4, §8.3, §10.3, §12.3) ----

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_server_datagram(RawDatagram dg) {
    // Demultiplex by first byte: STUN-formatted vs ChannelData (RFC 7983).
    if (dg.data.empty()) return {};
    if (is_channel_data(to_span(dg.data))) {
        return handle_channel_data(std::move(dg));
    }
    if (!byoio::stun::is_stun(to_span(dg.data))) return {};
    auto r = byoio::turn::decode(to_span(dg.data));
    if (!r) return {};  // malformed -> silently discard
    const auto& msg = r.value();
    // Correlate to a pending request by transaction id.
    auto it = pending_.find(msg.txn_id);
    if (it != pending_.end()) {
        return handle_response(it->second, msg, to_span(dg.data));
    }
    // A Data indication arrives with its own (new) transaction id.
    if (msg.method == kMethodData && msg.cls == MsgClass::Indication) {
        return handle_data_indication(msg, to_span(dg.data));
    }
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_response(Pending& p, const TurnMessage& msg,
                                                           ByteSpan raw) {
    // Everything except the transaction-id lookup (done by the caller)
    // is the shared response pipeline (RFC 8489 §6.3 + §9.2.5) -- see
    // stun/validate.hpp. Note this now also discards an unsigned
    // *Success* to the pre-401 unsigned Allocate, which the hand-rolled
    // version accepted (a spoofable relayed-address oracle).
    byoio::stun::ResponseCheck check;
    check.request_method = p.method;
    check.response_method = msg.method;
    check.response_cls = msg.cls;
    check.is_challenge_error =
        msg.cls == MsgClass::Error && is_challenge_code(peek_error_code(msg));
    check.require_fingerprint = false;  // TurnClient never sends FINGERPRINT
    check.signed_request = p.signed_request;
    check.long_term = true;  // TURN always uses long-term credentials (RFC 8656 §5)
    check.require_sha256 = p.names_password_algorithm;
    auto verdict =
        byoio::stun::check_response(raw, check, to_span(p.request_key), crypto_provider_);
    if (!verdict) return {};  // defensive: malformed counts as a discard
    if (verdict.value() == byoio::stun::ResponseVerdict::Discard) return {};
    if (verdict.value() == byoio::stun::ResponseVerdict::IntegrityViolated) {
        // §9.2.5: the response is discarded as if never received. UDP
        // retransmission continues and reports the violation at give-up;
        // reliable mode fails the transaction immediately. An unsigned 400
        // is never this verdict: check_response() discards it, on a reliable
        // transport as on UDP, and the transaction ends in a timeout.
        p.saw_integrity_violation = true;
        if (reliable_) {
            // The request's own failure, said for it as every failure is.
            TurnClientEvent ev{};
            ev.kind = failure_kind(p.method);
            ev.peer = p.peer;
            ev.channel = p.channel;
            ev.error = Error{ErrorCategory::Auth, 0, "response integrity violated"};
            emit(std::move(ev));
            // Copy what recovery needs before erasing the node `p`
            // lives in.
            const auto method = p.method;
            const auto lifetime = p.lifetime;
            pending_.erase(msg.txn_id);
            // A Delete that failed after the server said the allocation was
            // over closes it, the Error above having been reported.
            if (terminal_recover(method, lifetime)) close_gone();
        }
        return {};
    }
    // Handle first, erase after: handle_401/438 reissue needs `p`
    // (which lives in the map), so erasing up-front would dangle it.
    result<void, Error> resp = {};
    if (msg.cls == MsgClass::Success) {
        resp = handle_success(p, msg);
    } else {
        resp = handle_error(p, msg);
    }
    pending_.erase(msg.txn_id);
    return resp;
}

template <class CP>
inline std::uint16_t TurnClient<CP>::peek_error_code(const TurnMessage& msg) noexcept {
    for (const auto& a : msg.attrs) {
        if (a.type == kAttrErrorCode) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* e = std::get_if<byoio::stun::ErrorCode>(sv)) return e->code;
            }
        }
    }
    return 0;
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_success(Pending& p, const TurnMessage& msg) {
    switch (msg.method) {
        case kMethodAllocate:
            return handle_allocate_success(p, msg);
        case kMethodRefresh:
            return handle_refresh_success(p, msg);
        case kMethodCreatePermission:
            return handle_permission_success(p, msg);
        case kMethodChannelBind:
            return handle_channel_bind_success(p, msg);
        default:
            break;  // unknown method -> no-op (fallthrough to return {})
    }
    return {};
}

template <class CP>
inline void TurnClient<CP>::extract_addr(const TurnMessage& msg, TransportAddress& out) {
    for (const auto& a : msg.attrs) {
        if (a.type == kAttrXorMappedAddress) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* x = std::get_if<byoio::stun::XorMappedAddr>(sv)) {
                    out = x->addr;
                }
            }
        }
    }
}

// An Allocate success is applied only when it carries what RFC 8656 §7.2 has
// an Allocate success carry: XOR-RELAYED-ADDRESS, LIFETIME and
// XOR-MAPPED-ADDRESS, the lifetime granted being the server's default or
// more. RFC 8489 §6.3.3: before the client processes a success it does "any
// additional checking that the method or the specific usage requires" -- the
// STUN client's Binding checks its mapped address on that clause
// (stun/client.hpp). Without a relayed address there is nothing to advertise
// and without a lifetime nothing to keep, and a default address is not one:
// reported as Allocated, 0.0.0.0:0 was an address the application could send
// to. The transaction fails instead, at once and by name.
template <class CP>
inline result<void, Error> TurnClient<CP>::handle_allocate_success(Pending& p,
                                                                   const TurnMessage& msg) {
    std::optional<TransportAddress> relayed;
    std::optional<TransportAddress> srflx;
    std::optional<std::uint32_t> lifetime;
    std::optional<std::uint64_t> token;
    for (const auto& a : msg.attrs) {
        if (a.type == kAttrXorRelayedAddress) {
            if (const auto* v = std::get_if<XorRelayedAddress>(&a.value)) relayed = v->addr;
        } else if (a.type == kAttrXorMappedAddress) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* x = std::get_if<byoio::stun::XorMappedAddr>(sv)) srflx = x->addr;
            }
        } else if (a.type == kAttrLifetime) {
            if (const auto* v = std::get_if<Lifetime>(&a.value)) lifetime = v->seconds;
        } else if (a.type == kAttrReservationToken) {
            // RFC 8656 §18.10: "The server includes this attribute in a
            // success response to tell the client about the token", and does
            // so for an Allocate that asked to reserve the next-higher port
            // (§7.2). A request that asked and a success without one are
            // said in the event, below.
            if (const auto* v = std::get_if<ReservationToken>(&a.value)) token = v->token;
        }
    }
    const char* missing = !relayed ? "XOR-RELAYED-ADDRESS"
                          : !srflx ? "XOR-MAPPED-ADDRESS"
                                   : nullptr;
    if (missing || !lifetime || *lifetime == 0) {
        // The response passed the integrity check a signed request's response
        // must pass, so it is the server's own answer, and a retransmission
        // would bring the same one: nothing is waited for. The client is Idle
        // as after any Allocate that failed, for the application to ask again.
        // The server may hold an allocation the client cannot use until its
        // lifetime runs out; one asked for again from the same transport
        // address is answered 437 (§7.2), and the client sends no Delete.
        // Never a close: an Allocate is not the Delete whose failure
        // terminal_recover() reports one for.
        (void)terminal_recover(kMethodAllocate, p.lifetime);
        emit(TurnClientEvent{
            TurnClientEvent::Kind::Error,
            {},
            {},
            0,
            {},
            0,
            {},
            Error{ErrorCategory::Parse, 0,
                  std::string{"Allocate success without "} + (missing ? missing : "LIFETIME")}});
        return {};
    }
    alloc_.relayed = *relayed;
    alloc_.srflx = *srflx;
    alloc_.lifetime = *lifetime;
    // What the request asked and the success did not give (RFC 8656 §7.2):
    // an even port to EVEN-PORT, the R bit included; a token with the R bit;
    // the relayed address in the family REQUESTED-ADDRESS-FAMILY named. The
    // mapped address is not judged by it: the family asked for is the
    // relayed address's. The parity of an allocation made with a token is not
    // judged either, that port being the one above an even one.
    //
    // RFC 8656 §7.2: "If the REQUESTED-ADDRESS-FAMILY attribute is absent and
    // the server supports the IPv4 address family, the server MUST allocate an
    // IPv4 relayed transport address for the TURN client" -- and answers 440
    // if it does not support it. So an ordinary request is one for IPv4. One
    // that presents a RESERVATION-TOKEN asks for the reserved address, whose
    // family the token decides: none is assumed of it.
    const auto granted_family =
        relayed->family == byoio::core::Family::IPv4 ? kFamilyIpv4 : kFamilyIpv6;
    const auto asked_family = p.requested_family ? *p.requested_family : kFamilyIpv4;
    TurnClientEvent allocated{};
    allocated.kind = TurnClientEvent::Kind::Allocated;
    allocated.relayed = *relayed;
    allocated.srflx = *srflx;
    allocated.lifetime = *lifetime;
    allocated.reservation_token = token;
    allocated.odd_port = p.even_port && relayed->port % 2 != 0;
    allocated.no_reservation_token = p.reserve_pair && !token;
    allocated.other_address_family = !p.reservation_token && granted_family != asked_family;
    state_ = State::Allocated;
    arm_allocation_timers();
    emit(std::move(allocated));
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_refresh_success(Pending& p,
                                                                  const TurnMessage& msg) {
    // Transaction ownership (mirrors terminal_recover): only the Delete
    // transaction's own success (a Refresh with LIFETIME=0) closes the
    // allocation. An ordinary Refresh that was already pending when the
    // Delete started must report AllocationRefreshed and leave the
    // in-flight Delete alone -- keying on global state_ alone closed the
    // allocation and cancel_all() discarded the real Delete.
    const bool is_delete = p.method == kMethodRefresh && p.lifetime == 0;
    if (is_delete && state_ == State::Deleting) {
        state_ = State::Closed;
        cancel_all();
        emit(TurnClientEvent{
            TurnClientEvent::Kind::AllocationClosed, {}, {}, 0, {}, 0, {}, Error{}});
        return {};
    }
    // RFC 8656 §8.3: "If the client receives a success response to its Refresh
    // request with a non-zero lifetime, it updates its copy of the allocation
    // data structure with the time-to-expiry value contained in the response."
    // A success without LIFETIME gives no value to update by: the refresh is
    // not known to have succeeded. It fails as one answered with an error
    // does, and the allocation keeps the deadline it had.
    std::optional<std::uint32_t> lifetime;
    for (const auto& a : msg.attrs) {
        if (a.type == kAttrLifetime) {
            if (const auto* v = std::get_if<Lifetime>(&a.value)) lifetime = v->seconds;
        }
    }
    if (!lifetime) {
        emit(TurnClientEvent{TurnClientEvent::Kind::Error,
                             {},
                             {},
                             0,
                             {},
                             0,
                             {},
                             Error{ErrorCategory::Parse, 0, "Refresh success without LIFETIME"}});
        return {};
    }
    // RFC 8656 §8.2 has the success carry "the current value of the
    // time-to-expiry timer", and §8.3 has the client update its copy "with a
    // non-zero lifetime". A zero, on a Refresh that is not a Delete's, is the
    // server's word that the allocation is over: no renewal is reported and
    // nothing is armed. Reported as a renewal of no seconds, the client
    // stayed allocated until the next timer tick, and took a Send meanwhile.
    // With no Delete in flight the allocation closes on the response, as on
    // a 437. With one in flight the Delete reports the end by its own
    // outcome (allocation_gone_): no tick ends the allocation first, which
    // left the Delete's later reply with no event to report; a failure or a
    // timeout closes it after the Error that says so, where a return to
    // Allocated took a Send and a later grant revived it; a success or a
    // 437 closes it as ever.
    if (*lifetime == 0) {
        if (state_ == State::Deleting) {
            // The first of the two to say the allocation is over is kept.
            if (allocation_gone_ == GoneBy::None) allocation_gone_ = GoneBy::NoLifetime;
            emit(TurnClientEvent{
                TurnClientEvent::Kind::Error,
                {},
                {},
                0,
                {},
                0,
                {},
                Error{ErrorCategory::Transaction, 0, "Refresh success with LIFETIME zero"}});
            return {};
        }
        state_ = State::Closed;
        cancel_all();
        emit(TurnClientEvent{TurnClientEvent::Kind::AllocationClosed,
                             {},
                             {},
                             0,
                             {},
                             0,
                             {},
                             Error{ErrorCategory::Transaction, 0, kAllocationGoneNoLifetime}});
        return {};
    }
    // The server has said this allocation is over (allocation_gone_), and
    // the Delete in flight has not reported its outcome: a grant to another
    // Refresh does not bring the allocation back. It is not applied, and said
    // as it was said to be over. A success for a CreatePermission or a
    // ChannelBind in flight is not applied either, and is said the same way.
    if (allocation_gone_ != GoneBy::None) {
        emit(TurnClientEvent{TurnClientEvent::Kind::Error,
                             {},
                             {},
                             0,
                             {},
                             0,
                             {},
                             Error{ErrorCategory::Transaction, 0,
                                   std::string{"Refresh success not applied: "} + gone_cause()}});
        return {};
    }
    alloc_.lifetime = *lifetime;
    // Expiry bookkeeping is always truthful -- the grant extends
    // the allocation regardless of maintenance policy (skipping it
    // left the client closing a live allocation early, or Allocated
    // past its real deadline, after a suspended Refresh + failed
    // Delete). Only the automatic refresh scheduling is suppressed
    // while maintenance is suspended.
    alloc_expiry_at_ = TurnClient::now() + std::chrono::seconds(alloc_.lifetime);
    if (alloc_maintenance_eligible(p)) arm_allocation_timers();
    emit(TurnClientEvent{TurnClientEvent::Kind::AllocationRefreshed,
                         alloc_.relayed,
                         alloc_.srflx,
                         alloc_.lifetime,
                         {},
                         0,
                         {},
                         Error{}});
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_permission_success(Pending& p,
                                                                     const TurnMessage& /*msg*/) {
    // The server has said this allocation is over (allocation_gone_), and the
    // Delete in flight has not reported its outcome: there is no allocation
    // to install a permission on. Reported PermissionOk, it said there was
    // one. Not installed, and said as it was said to be over: by the failure
    // of its own request, the kind every failure of one takes
    // (failure_kind()), with its peer.
    if (allocation_gone_ != GoneBy::None) {
        emit(
            TurnClientEvent{failure_kind(p.method),
                            {},
                            {},
                            0,
                            p.peer,
                            0,
                            {},
                            Error{ErrorCategory::Transaction, 0,
                                  std::string{"Permission success not applied: "} + gone_cause()}});
        return {};
    }
    // Permission installed/refreshed: expiry = now + 300s (RFC 8656 §9).
    const auto now = TurnClient::now();
    permissions_[permission_key(p.peer)] =
        Permission{perm_maintenance_eligible(p) ? std::optional<TimePoint>{now + kPermissionRefresh}
                                                : std::optional<TimePoint>{},
                   now + kPermissionLifetime};
    emit(TurnClientEvent{TurnClientEvent::Kind::PermissionOk, {}, {}, 0, p.peer, 0, {}, Error{}});
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_channel_bind_success(Pending& p,
                                                                       const TurnMessage& /*msg*/) {
    // The same for a channel, and for the permission a ChannelBind installs
    // (§12.2): not bound, and said as it was said to be over, by the failure
    // of its own request (failure_kind()), with the peer and the channel.
    if (allocation_gone_ != GoneBy::None) {
        emit(TurnClientEvent{
            failure_kind(p.method),
            {},
            {},
            0,
            p.peer,
            p.channel,
            {},
            Error{ErrorCategory::Transaction, 0,
                  std::string{"ChannelBind success not applied: "} + gone_cause()}});
        return {};
    }
    const auto now = TurnClient::now();
    channels_[p.channel] =
        Channel{p.peer,
                chan_maintenance_eligible(p) ? std::optional<TimePoint>{now + kChannelRefresh}
                                             : std::optional<TimePoint>{},
                now + kChannelLifetime};
    // ChannelBind also installs/refreshes a permission for the peer (RFC 8656 §12.2).
    permissions_[permission_key(p.peer)] =
        Permission{perm_maintenance_eligible(p) ? std::optional<TimePoint>{now + kPermissionRefresh}
                                                : std::optional<TimePoint>{},
                   now + kPermissionLifetime};
    emit(TurnClientEvent{
        TurnClientEvent::Kind::ChannelBound, {}, {}, 0, p.peer, p.channel, {}, Error{}});
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_error(Pending& p, const TurnMessage& msg) {
    std::uint16_t code = 0;
    std::optional<std::string> reason;
    for (const auto& a : msg.attrs) {
        if (a.type == kAttrErrorCode) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* e = std::get_if<byoio::stun::ErrorCode>(sv)) {
                    code = e->code;
                    if (!e->reason.empty()) reason = e->reason;
                }
            }
        }
    }
    switch (code) {
        case 401:
            return handle_401(p, msg);  // Unauthenticated -> long-term re-auth
        case 438:
            return handle_438(p, msg);  // Stale Nonce -> re-auth
        case 300:
            return handle_300(p, msg);  // Try Alternate -> redirect
        case 437: {
            // RFC 8656 §5: "A client receiving a 437 error response to a
            // request other than Allocate MUST assume the allocation no
            // longer exists." §8.3: "If the client receives a 437 (Allocation
            // Mismatch) error response to a request to delete the allocation,
            // then the allocation no longer exists and it should consider its
            // request as having effectively succeeded." Retransmitted deletes
            // produce 437 per §8.2.
            //
            // The response is read as answering the request it names, as
            // every other outcome here is. A 437 to the Delete completes it.
            // A 437 to another request while a Delete is in flight fails
            // that request and says the allocation is gone: the Delete
            // reports the end by its own outcome (allocation_gone_). Taken
            // as the Delete's whichever request it answered, it reported the
            // Delete complete with that request's peer, cancelled the
            // Delete, and the Delete's own reply then had no event to report.
            if (p.method == kMethodRefresh && p.lifetime == 0) {
                state_ = State::Closed;
                cancel_all();
                emit(TurnClientEvent{
                    TurnClientEvent::Kind::AllocationClosed,
                    {},
                    {},
                    0,
                    {},
                    0,
                    {},
                    Error{ErrorCategory::Transaction, code, "allocation gone (delete complete)"}});
                return {};
            }
            // Copy what the event needs before cancel_all() clears the
            // pending map `p` lives in (the caller only re-erases by key,
            // which is a safe no-op once emptied). Said for the request it
            // answers, by the kind of its own failure.
            auto failure = TurnClientEvent{failure_kind(p.method),
                                           {},
                                           {},
                                           0,
                                           p.peer,
                                           p.channel,
                                           {},
                                           Error{ErrorCategory::Transaction, code,
                                                 reason.value_or("allocation no longer exists")}};
            if (state_ == State::Deleting) {
                // The first of the two to say the allocation is over is kept.
                if (allocation_gone_ == GoneBy::None) allocation_gone_ = GoneBy::AnotherRequest437;
                emit(std::move(failure));
                return {};
            }
            state_ = State::Closed;
            cancel_all();
            emit(std::move(failure));
            return {};
        }
        default: {
            // Terminal errors must not wedge the state machine: a failed
            // Allocate returns to Idle (same as the auth-challenge
            // failure path) so it can be retried, and a failed delete
            // leaves the still-live allocation usable. A Delete that
            // failed after the server said the allocation was over
            // closes it instead, once this Error is reported.
            const bool closes = terminal_recover(p.method, p.lifetime);
            // Said for the request, by the kind of its failure.
            auto ek = failure_kind(p.method);
            emit(TurnClientEvent{
                ek,
                {},
                {},
                0,
                p.peer,
                p.channel,
                {},
                Error{ErrorCategory::Transaction, code, reason.value_or("TURN error")}});
            if (closes) close_gone();
            return {};
        }
    }
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_401(Pending& p, const TurnMessage& msg) {
    return handle_challenge(p, msg, 401);
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_438(Pending& p, const TurnMessage& msg) {
    return handle_challenge(p, msg, 438);
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_challenge(Pending& p, const TurnMessage& msg,
                                                            std::uint16_t code) {
    std::string realm, nonce;
    for (const auto& a : msg.attrs) {
        if (const auto* value = std::get_if<AttrValue>(&a.value)) {
            if (const auto* text = std::get_if<byoio::stun::TextAttr>(value)) {
                if (a.type == kAttrRealm) realm = text->s;
                if (a.type == kAttrNonce) nonce = text->s;
            }
        }
    }
    // RFC 8489 §9.2.5 has the nonce cookie tested first. A challenge whose
    // nonce announces password algorithms but lists none had the list taken
    // away on the road (§9.2.1), and one listing nothing a key can be derived
    // for cannot be answered: the client "MUST NOT retry the request with a
    // new transaction".
    const auto algorithms = byoio::stun::read_challenge_algorithms(msg, nonce);
    if (algorithms.refuse) {
        fail_reissue(p, Error{ErrorCategory::Auth, code, std::string{algorithms.refusal}});
        return {};
    }
    if (creds_.username.empty() || creds_.password.empty() ||
        !byoio::stun::retry_authentication_challenge(code, p.auth_realm, realm, nonce,
                                                     p.auth_rounds)) {
        fail_reissue(
            p, Error{ErrorCategory::Auth, code, "invalid or repeated authentication challenge"});
        return {};
    }
    // The challenge's credentials are adopted by reissue(), and only if the
    // request can be built under them.
    return reissue(p, std::move(realm), std::move(nonce), algorithms);
}

template <class CP>
inline result<void, Error> TurnClient<CP>::reissue(
    Pending& p, std::string realm, std::string nonce,
    const byoio::stun::ChallengeAlgorithms& algorithms) {
    auto old_txn = p.txn_id;
    auto new_id = byoio::stun::random_txn_id(crypto_provider_);
    // Re-decode the original request, patch txn id + USERNAME/NONCE/REALM, re-encode.
    auto decoded = byoio::turn::decode(to_span(p.encoded));
    if (!decoded) {
        fail_reissue(p, decoded.error());
        return {};
    }
    auto& m = decoded.value();
    m.txn_id = new_id;
    // Strip the integrity attributes from the decoded message (they were
    // computed over the old txn id / nonce and must not be re-encoded);
    // build_request() signs again.
    byoio::stun::erase_integrity(m);
    // Built before anything about the transaction changes. A challenge can be
    // too large to re-issue under: a REALM long enough that the request has
    // no room left for MESSAGE-INTEGRITY. The transaction then ends, and the
    // client keeps the credentials it had -- ones that cannot be signed
    // with must not be adopted. (build_request() adds or replaces USERNAME,
    // REALM and NONCE; per RFC 8489 §9.2.2 the USERNAME is the bare username
    // (e.g. "alice"), not "alice:realm" -- the realm travels in REALM.)
    Credentials next = creds_;
    next.realm = std::move(realm);
    next.nonce = std::move(nonce);
    // A challenge that lists password algorithms is negotiated with. One that
    // lists none leaves what an earlier one negotiated in place: §9.2.5 has
    // every request after a listed challenge signed with
    // MESSAGE-INTEGRITY-SHA256 only.
    if (algorithms.listed) {
        next.password_algorithms = algorithms.listed;
        next.password_algorithm = algorithms.algorithm;
    }
    auto built = build_request(m, next);
    if (!built) {
        fail_reissue(p, built.error());
        return {};
    }
    ++p.auth_rounds;
    creds_ = std::move(next);
    p.txn_id = new_id;
    p.request_key = std::move(built.value().request_key);
    p.encoded = std::move(built.value().encoded);
    p.signed_request = true;  // reissue() always runs post-challenge, with a nonce in hand
    p.names_password_algorithm = built.value().names_password_algorithm;
    p.auth_realm = std::move(built.value().auth_realm);
    p.retx.arm(now());
    pending_[new_id] = std::move(p);
    pending_.erase(old_txn);
    enqueue_outbound(pending_[new_id].encoded);
    return {};
}

template <class CP>
inline void TurnClient<CP>::fail_reissue(Pending& p, Error error) {
    // Reported the way a transaction that ends on the response path always
    // is: as an event, after the state it held is recovered. Copy what the
    // recovery needs before the caller erases the node `p` lives in.
    const auto method = p.method;
    const auto lifetime = p.lifetime;
    const auto peer = p.peer;
    const auto channel = p.channel;
    const bool closes = terminal_recover(method, lifetime);
    emit(TurnClientEvent{failure_kind(method), {}, {}, 0, peer, channel, {}, std::move(error)});
    if (closes) close_gone();
}

template <class CP>
inline void TurnClient<CP>::replace_text_attr(TurnMessage& m, std::uint16_t type,
                                              std::string_view s) {
    m.attrs.erase(std::remove_if(m.attrs.begin(), m.attrs.end(),
                                 [type](const TurnAttr& a) { return a.type == type; }),
                  m.attrs.end());
    // Build the shared STUN text attribute and wrap it as a TurnAttrValue holding
    // an AttrValue (delegation).  Constructing in three steps avoids nested-variant
    // brace-init ambiguity.
    std::string text{s};
    TextAttr ta{std::move(text)};
    AttrValue av(std::in_place_type<TextAttr>, std::move(ta));
    m.attrs.push_back(TurnAttr{type, TurnAttrValue{std::move(av)}});
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_300(Pending& p, const TurnMessage& msg) {
    for (const auto& a : msg.attrs) {
        if (a.type == byoio::stun::kAttrAlternateServer) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* ma = std::get_if<byoio::stun::MappedAddr>(sv)) {
                    // The first one, and then stop. A server that offers a
                    // second address, of the other family, puts it after the
                    // one of the request's own family (RFC 8489 §10).
                    alternate_server_ = ma->addr;
                    break;
                }
            }
        }
    }
    // The request's own failure, said for it as every failure is, with its
    // peer and its channel. Copy what the event needs before the node `p`
    // lives in is erased.
    const auto method = p.method;
    const auto peer = p.peer;
    const auto channel = p.channel;
    const bool closes = terminal_recover(p.method, p.lifetime);
    pending_.erase(msg.txn_id);
    emit(TurnClientEvent{failure_kind(method),
                         {},
                         {},
                         0,
                         peer,
                         channel,
                         {},
                         Error{ErrorCategory::Transaction, 300, "Try Alternate"}});
    if (closes) close_gone();
    return {};
}

// ---- Data indications and ChannelData (RFC 8656 §11.4, §12.4-§12.6) ----

template <class CP>
inline bool TurnClient<CP>::permission_live_for(const TransportAddress& peer) const {
    // The server has said the allocation is over: nothing is active on it,
    // whatever the maps still hold for the Delete in flight.
    if (allocation_gone_ != GoneBy::None) return false;
    const auto it = permissions_.find(permission_key(peer));
    return it != permissions_.end() && it->second.expiry_at && now() < *it->second.expiry_at;
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_data_indication(const TurnMessage& msg,
                                                                  ByteSpan raw) {
    // RFC 8489 §6.3.2: "If the indication contains unknown comprehension-required
    // attributes, the indication is discarded and processing ceases." Read off
    // the datagram as the decoders read it, so an attribute after
    // MESSAGE-INTEGRITY is ignored here too (§9). Until here such an
    // indication was let in as what it carried.
    if (!byoio::stun::unknown_comprehension_required(raw).empty()) return {};
    // RFC 8656 §11.4: a Data indication always carries XOR-PEER-ADDRESS.
    // A malformed/forged one without it is discarded, not delivered with
    // a fabricated 0.0.0.0:0 peer the app might treat as a reply target.
    bool got_peer = false;
    TransportAddress peer;
    bool has_data = false;
    Bytes data;
    bool has_icmp = false;
    Icmp icmp;
    for (const auto& a : msg.attrs) {
        if (a.type == kAttrXorPeerAddress) {
            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                peer = v->addr;
                got_peer = true;
            }
        } else if (a.type == kAttrData) {
            if (const auto* v = std::get_if<Data>(&a.value)) {
                data = v->data;
                has_data = true;
            }
        } else if (a.type == kAttrIcmp) {
            if (const auto* v = std::get_if<Icmp>(&a.value)) {
                icmp = *v;
                has_icmp = true;
            }
        }
    }
    if (!got_peer) return {};
    // RFC 8656 §11.4: the client SHOULD check that the peer is one it
    // believes it has an active permission for, and discard the indication
    // otherwise. So nothing is delivered for a peer no permission was
    // installed for, nor once a permission's lifetime is past -- before any
    // timer drive reports it --, nor once the server has said the allocation
    // is over; a closed client has none. While a Delete is in flight and the
    // server has not said so, the allocation is still the client's, and data
    // for a permitted peer is delivered.
    if (!permission_live_for(peer)) return {};
    // RFC 8656 §11.4: the indication is let in as what it carries, a DATA
    // attribute or an ICMP attribute, and discarded with neither; a DATA
    // attribute may hold zero bytes, and is delivered then, as data. With an
    // ICMP attribute (§11.6) the error is signalled to the application, from
    // the peer, with the attribute's type, code and Error Data -- and nothing
    // of a DATA attribute beside it, the indication being the ICMP's.
    if (has_icmp) {
        TurnClientEvent ev{};
        ev.kind = TurnClientEvent::Kind::PeerIcmp;
        ev.peer = peer;
        ev.icmp = icmp;
        emit(std::move(ev));
        return {};
    }
    if (!has_data) return {};
    emit(TurnClientEvent{
        TurnClientEvent::Kind::DataFromPeer, {}, {}, 0, peer, 0, std::move(data), Error{}});
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::handle_channel_data(RawDatagram dg) {
    auto r = byoio::turn::decode_channel_data(to_span(dg.data));
    if (!r) return {};
    const auto& cd = r.value();
    auto it = channels_.find(cd.channel);
    if (it == channels_.end() || !it->second.expiry_at || now() >= *it->second.expiry_at)
        return {};  // unbound or expired channel -> discard
    // RFC 8656 §12.6: on the client it is RECOMMENDED to discard a
    // ChannelData message if it believes there is no active permission
    // towards the peer. A binding lives twice as long as the permission it
    // was bound under, so the two are checked apart.
    if (!permission_live_for(it->second.peer)) return {};
    emit(TurnClientEvent{TurnClientEvent::Kind::DataFromPeer,
                         {},
                         {},
                         0,
                         it->second.peer,
                         cd.channel,
                         cd.data,
                         Error{}});
    return {};
}

}  // namespace byoio::turn
