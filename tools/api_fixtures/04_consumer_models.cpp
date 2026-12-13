// The shapes a consumer supplies: a type of the consumer's own for each of
// the library's nine concepts and for its one requires-clause, and two
// credential policies, one written on the hook a server asked for before
// v0.21.0 and one on the hook that replaced it. What a concept asks for is
// what a consumer's type has to have, so each is held by a static_assert, and
// the crypto provider is given to every class template that takes one. A
// concept tightened, a requirement added or a hook renamed ends one of these.
#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "byoio/core/clock.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/check_transaction.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/ice/mdns.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/nonce.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/stun/uri.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"

namespace byoio_fixtures::consumer_models {

void keep(const void*) noexcept {}

// ---- Clock (byoio/core/clock.hpp): a clock that only knows whole seconds ----

struct TickClock {
    using duration = std::chrono::seconds;
    using time_point = std::chrono::time_point<TickClock>;

    time_point now() const noexcept { return tick_; }
    time_point tick_{std::chrono::seconds{3}};
};
static_assert(byoio::core::Clock<TickClock>);

// ---- Protocol (byoio/core/concepts.hpp): a machine of the consumer's own ----

class Ratchet {
public:
    using rout_type = unsigned;
    using wout_type = unsigned;
    using eout_type = unsigned;
    using error_type = byoio::core::Error;
    using time_type = byoio::core::FakeClock::time_point;

    byoio::core::result<void, error_type> handle_read(unsigned steps) {
        count_ += steps;
        return {};
    }
    byoio::core::result<void, error_type> handle_write(unsigned steps) {
        return handle_read(steps);
    }
    byoio::core::result<void, error_type> handle_event(unsigned) { return {}; }
    byoio::core::result<void, error_type> handle_timeout(time_type at) {
        count_ += static_cast<unsigned>(at.time_since_epoch().count());
        return {};
    }
    std::optional<rout_type> poll_read() { return count_++; }
    std::optional<wout_type> poll_write() { return std::nullopt; }
    std::optional<eout_type> poll_event() { return std::nullopt; }
    std::optional<time_type> poll_timeout() { return std::nullopt; }
    byoio::core::result<void, error_type> close() {
        count_ = 0;
        return {};
    }

private:
    unsigned count_ = 0;
};
static_assert(byoio::core::Protocol<Ratchet, unsigned, unsigned, unsigned>);

// ---- HasInstanceClock (byoio/transport/blocking_udp.hpp) ----
//
// The README's clock contract: a machine whose time is a value exposes
// set_now() for the adapter to call before every input. The library's own
// machines do; here is one of a consumer's.

class TimedRatchet {
public:
    using time_type = byoio::core::FakeClock::time_point;
    void set_now(time_type now) noexcept { now_ = now; }
    time_type now_{};
};
static_assert(byoio::transport::HasInstanceClock<TimedRatchet>);

// ---- CryptoProvider (byoio/crypto/crypto_provider.hpp): a provider of the
// consumer's own, every method const ----
//
// A stand-in with no cryptography in it: each digest is the sum of the bytes
// it was given, repeated. It is what a consumer writes to work without
// OpenSSL behind it, as include/byoio/crypto/README.md describes.

class SumCrypto {
public:
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key,
                                        byoio::core::ByteSpan msg) const {
        return spread<20>(sum(key) + sum(msg));
    }
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan key,
                                          byoio::core::ByteSpan msg) const {
        return spread<32>(sum(key) + 31 * sum(msg));
    }
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan msg) const {
        return spread<32>(sum(msg));
    }
    std::array<std::byte, 16> md5(byoio::core::ByteSpan msg) const { return spread<16>(sum(msg)); }
    std::uint32_t crc32(byoio::core::ByteSpan msg) const { return sum(msg); }
    void random_bytes(byoio::core::MutByteSpan out) const {
        for (auto& byte : out) byte = static_cast<std::byte>(sum_++ & 0xFF);
    }

private:
    template <std::size_t N>
    static std::array<std::byte, N> spread(std::uint32_t value) {
        std::array<std::byte, N> out{};
        out.fill(static_cast<std::byte>(value & 0xFF));
        return out;
    }
    static std::uint32_t sum(byoio::core::ByteSpan bytes) {
        std::uint32_t total = 0;
        for (const auto byte : bytes) total += std::to_integer<std::uint8_t>(byte);
        return total;
    }
    mutable std::uint32_t sum_ = 0;
};
static_assert(byoio::crypto::CryptoProvider<SumCrypto>);

// Every class template that takes a provider, given this one.

void stun_client_with(const byoio::stun::StunClientCmd& command,
                      const byoio::core::TransportAddress& source, byoio::stun::TimePoint now) {
    const byoio::stun::StunClientTransaction<SumCrypto> transaction{command};
    const byoio::stun::ServerNonces<SumCrypto> nonces{SumCrypto{}};
    const auto issued = nonces.issue(source, now, SumCrypto{});
    keep(&transaction);
    keep(&issued);
}

void stun_server_with(const byoio::core::TransportAddress& source) {
    byoio::stun::StunServerAgent<SumCrypto> server;
    (void)server.handle_read({source, {}});
    keep(&server);
}

void turn_client_with(const byoio::core::TransportAddress& server) {
    const byoio::turn::TurnClient<SumCrypto> client{server, {"alice", "example.org", "secret", ""}};
    keep(&client);
}

void turn_server_with(const byoio::core::TransportAddress& source) {
    byoio::turn::TurnServerAgent<SumCrypto> server;
    (void)server.handle_read({source, {}});
    keep(&server);
}

void ice_agent_with(const byoio::ice::IceAgentConfig& config) {
    const byoio::ice::IceAgent<SumCrypto> agent{config};
    keep(&agent);
}

void check_transaction_with(const byoio::stun::RetxPolicy& policy) {
    const byoio::ice::CheckClientTransaction<SumCrypto> transaction{policy};
    keep(&transaction);
}

void gatherer_with(const byoio::ice::GatherConfig& config) {
    const byoio::ice::CandidateGatherer<SumCrypto> gatherer{config};
    keep(&gatherer);
}

// ---- InterfaceEnumerator (byoio/ice/gather.hpp) ----

class ListedInterfaces {
public:
    byoio::core::result<std::vector<byoio::ice::InterfaceAddress>, byoio::core::Error> enumerate() {
        return std::vector<byoio::ice::InterfaceAddress>{
            {byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, 0)}};
    }
};
static_assert(byoio::ice::InterfaceEnumerator<ListedInterfaces>);

// ---- MdnsRegistrar and MdnsResolver (byoio/ice/mdns.hpp) ----

class PublishedNames {
public:
    byoio::core::result<void, byoio::core::Error> register_name(
        const std::string& name, const byoio::core::TransportAddress& address) {
        published_.push_back(name);
        keep(&address);
        return {};
    }

private:
    std::vector<std::string> published_;
};
static_assert(byoio::ice::MdnsRegistrar<PublishedNames>);

class ResolvedNames {
public:
    byoio::core::result<byoio::core::TransportAddress, byoio::core::Error> resolve(
        const std::string& name) {
        if (name.empty()) return byoio::core::Error{};
        return byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, 1000);
    }
};
static_assert(byoio::ice::MdnsResolver<ResolvedNames>);

// ---- DnsResolver (byoio/stun/uri.hpp) ----

class LookedUp {
public:
    byoio::core::result<std::vector<byoio::core::TransportAddress>, byoio::core::Error> resolve(
        const byoio::stun::StunUri& uri) {
        if (uri.host.empty()) return byoio::core::Error{};
        return std::vector<byoio::core::TransportAddress>{
            byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, uri.port)};
    }
};
static_assert(byoio::stun::DnsResolver<LookedUp>);

// ---- MethodHandler (byoio/stun/server.hpp) ----

class BindingOnly {
public:
    std::optional<byoio::stun::StunMessage> handle(const byoio::stun::StunMessage& request,
                                                   byoio::core::TransportAddress source) {
        if (request.method != byoio::stun::kMethodBinding) return std::nullopt;
        keep(&source);
        return byoio::stun::StunMessage{};
    }
};
static_assert(byoio::stun::MethodHandler<BindingOnly>);

// ---- The requires-clause of generate_mdns_name() (byoio/ice/mdns.hpp) ----
//
// A generator of the standard library's and one of the consumer's own, each a
// uniform random bit generator that is no crypto provider; a provider, which is
// no generator, const and not; and a type that is both. The clause keeps the
// generator's overload from a provider, by either of its halves, and from a
// type that is both by the half that asks that a generator be no provider
// alone: a generator that one is, so only that half tells.

struct Twister {
    using result_type = std::uint64_t;
    static constexpr result_type min() noexcept { return 0; }
    static constexpr result_type max() noexcept { return std::numeric_limits<result_type>::max(); }
    result_type operator()() noexcept {
        state_ = state_ * 6364136223846793005ULL + 1442695040888963407ULL;
        return state_;
    }
    result_type state_ = 1;
};
static_assert(std::uniform_random_bit_generator<Twister>);

// What the header's comment says of such a type: the constraint keeps the
// generator's overload from it, and the provider's takes it.
class Both {
public:
    using result_type = std::uint64_t;
    static constexpr result_type min() noexcept { return 0; }
    static constexpr result_type max() noexcept { return std::numeric_limits<result_type>::max(); }
    result_type operator()() noexcept { return ++state_; }
    result_type state_ = 0;

    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan, byoio::core::ByteSpan) const {
        return {};
    }
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan, byoio::core::ByteSpan) const {
        return {};
    }
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan) const { return {}; }
    std::array<std::byte, 16> md5(byoio::core::ByteSpan) const { return {}; }
    std::uint32_t crc32(byoio::core::ByteSpan) const { return 0; }
    void random_bytes(byoio::core::MutByteSpan out) const {
        if (!out.empty()) out[0] = std::byte{1};
    }
};
static_assert(std::uniform_random_bit_generator<Both>);
static_assert(byoio::crypto::CryptoProvider<Both>);

void mdns_names() {
    std::mt19937_64 standard{7};
    Twister own{7};
    const auto from_standard = byoio::ice::generate_mdns_name(standard);
    const auto from_owned = byoio::ice::generate_mdns_name(own);
    // The other overload, which the README names for a name that must not be
    // predictable. The provider is not const here: the generator's overload
    // takes a non-const reference, which would bind the better, and the clause
    // keeps it from a provider.
    SumCrypto provider;
    const auto from_provider = byoio::ice::generate_mdns_name(provider);
    // And a type that is both goes to the provider's overload, which is the
    // one that takes a const reference.
    Both both;
    using taken = decltype(&byoio::ice::generate_mdns_name<Both>);
    static_assert(std::is_same_v<taken, std::string (*)(const Both&)>);
    const auto from_both = byoio::ice::generate_mdns_name(both);
    keep(&from_standard);
    keep(&from_owned);
    keep(&from_provider);
    keep(&from_both);
}

// ---- CredentialPolicy: the hook a server asked for before, and the one it
// asks for now ----

// Written on long_term_key() alone, as a policy for MD5 was before
// v0.21.0: it is still asked, and it still serves MD5 alone.
class Md5Keys : public byoio::stun::CredentialPolicy {
public:
    [[nodiscard]] std::optional<byoio::core::Bytes> long_term_key(
        std::string_view username, std::string_view realm) const override {
        const byoio::crypto::OpenSSLCrypto crypto;
        return byoio::stun::long_term_key_md5(username, realm, "secret", crypto);
    }
};

// Written on stored_long_term_key(): a key kept for either algorithm, and the
// algorithms listed, most preferred first.
class KeysOfEitherAlgorithm : public byoio::stun::CredentialPolicy {
public:
    [[nodiscard]] std::optional<byoio::core::Bytes> stored_long_term_key(
        std::string_view username, std::string_view realm, std::uint16_t algorithm) const override {
        const byoio::crypto::OpenSSLCrypto crypto;
        switch (algorithm) {
            case byoio::stun::kPwdAlgMd5:
                return byoio::stun::long_term_key_md5(username, realm, "secret", crypto);
            case byoio::stun::kPwdAlgSha256:
                return byoio::stun::long_term_key_sha256(username, realm, "secret", crypto);
            default:
                return std::nullopt;
        }
    }
    [[nodiscard]] std::vector<std::uint16_t> password_algorithms() const override {
        return {byoio::stun::kPwdAlgSha256, byoio::stun::kPwdAlgMd5};
    }
};

// Both given to both servers, the only two consumers of a policy.
void stun_server_with(byoio::stun::CredentialPolicy& policy) {
    const byoio::stun::StunServerAgent<> on_md5_keys{&policy};
    keep(&on_md5_keys);
}

void turn_server_with(byoio::stun::CredentialPolicy& policy) {
    const byoio::turn::TurnServerAgent<> on_keys{&policy};
    keep(&on_keys);
}

void servers_with_either_policy() {
    Md5Keys md5_keys;
    KeysOfEitherAlgorithm either_keys;
    stun_server_with(md5_keys);
    turn_server_with(md5_keys);
    stun_server_with(either_keys);
    turn_server_with(either_keys);
}

}  // namespace byoio_fixtures::consumer_models
