// Socket-visible reliable byte streams. No TCP packet/congestion-control model.
// The network must outlive its sockets; virtual time never uses a real clock.
#pragma once

#include <algorithm>
#include <cstddef>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/detail/xorshift64.hpp"
#include "byoio/netsim/time.hpp"

namespace byoio::netsim {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::TransportAddress;

enum class StreamState {
    Unbound,
    Bound,
    Listening,
    Connecting,
    Connected,
    Refused,
    TimedOut,
    Reset,
    Closed
};
enum class ConnectOutcome { Accept, Refuse, Blackhole };
struct StreamConfig {
    Duration connect_delay{};
    Duration connect_timeout{std::chrono::seconds(5)};
    Duration latency{};
    Duration jitter{};
    std::size_t capacity = std::size_t{64} * 1024;  // per direction, in-flight + unread bytes
    std::size_t max_write = std::numeric_limits<std::size_t>::max();
    std::size_t max_read = std::numeric_limits<std::size_t>::max();
    ConnectOutcome outcome = ConnectOutcome::Accept;
};
struct StreamRead {
    enum class Kind { Data, WouldBlock, Eof, Reset } kind = Kind::WouldBlock;
    Bytes bytes;
};

class SimStreamSocket;
class SimStreamNetwork {
public:
    explicit SimStreamNetwork(std::uint64_t seed = 1) : rng_(seed) {}
    [[nodiscard]] TimePoint now() const noexcept { return now_; }
    void advance(Duration d) {
        if (d < Duration::zero()) throw std::invalid_argument("negative stream time advance");
        advance_to(now_ + d);
    }
    void advance_to(TimePoint t) {
        if (t < now_) throw std::invalid_argument("stream clock cannot go backwards");
        now_ = t;
        // complete_connect can append an endpoint: index iteration avoids invalidation.
        const auto count = endpoints_.size();
        for (std::size_t id = 0; id < count; ++id) {
            auto& e = endpoints_[id];
            if (e.state != StreamState::Connecting) continue;
            if (e.deadline <= now_ &&
                (e.config.outcome == ConnectOutcome::Blackhole || e.deadline <= e.connect_at)) {
                e.state = StreamState::TimedOut;
            } else if (e.config.outcome != ConnectOutcome::Blackhole && e.connect_at <= now_) {
                complete_connect(id);
            }
        }
    }
    [[nodiscard]] std::optional<TimePoint> poll_timeout() const {
        std::optional<TimePoint> next;
        auto add = [&](TimePoint t) {
            if (t > now_ && (!next || t < *next)) next = t;
        };
        for (const auto& e : endpoints_) {
            if (e.state == StreamState::Connecting) {
                add(e.deadline);
                if (e.config.outcome != ConnectOutcome::Blackhole) add(e.connect_at);
            }
            if (!e.incoming.empty()) add(e.incoming.front().at);
            if (e.fin_at) add(*e.fin_at);
        }
        return next;
    }

private:
    friend class SimStreamSocket;
    struct Chunk {
        TimePoint at;
        Bytes bytes;
        std::size_t offset = 0;
    };
    struct Endpoint {
        StreamState state = StreamState::Unbound;
        std::optional<TransportAddress> local;
        std::optional<TransportAddress> remote;
        std::optional<std::size_t> peer;
        StreamConfig config;
        TimePoint connect_at{}, deadline{}, last_delivery{};
        std::deque<Chunk> incoming;
        std::size_t buffered = 0;
        bool write_closed = false;
        std::optional<TimePoint> fin_at;
        std::deque<std::size_t> accepted;
        std::size_t backlog = 0;
    };
    std::size_t create() {
        endpoints_.emplace_back();
        return endpoints_.size() - 1;
    }
    Endpoint& endpoint(std::size_t id) { return endpoints_.at(id); }
    const Endpoint& endpoint(std::size_t id) const { return endpoints_.at(id); }
    void bind(std::size_t id, TransportAddress address) {
        auto& e = endpoint(id);
        if (e.state != StreamState::Unbound) throw std::logic_error("stream already bound");
        if (address.port == 0) {
            bool found = false;
            for (std::size_t i = 0; i < 16384; ++i) {
                address.port = next_port_++;
                if (next_port_ == 0) next_port_ = 49152;
                if (!bound_.contains(address)) {
                    found = true;
                    break;
                }
            }
            if (!found) throw std::runtime_error("stream port pool exhausted");
        }
        if (bound_.contains(address)) throw std::invalid_argument("stream address already bound");
        bound_[address] = id;
        e.local = address;
        e.state = StreamState::Bound;
    }
    static void validate(const StreamConfig& c) {
        if (c.connect_delay < Duration::zero() || c.connect_timeout <= Duration::zero() ||
            c.latency < Duration::zero() || c.jitter < Duration::zero() || c.capacity == 0 ||
            c.max_write == 0 || c.max_read == 0)
            throw std::invalid_argument("invalid stream configuration");
    }
    void connect(std::size_t id, TransportAddress remote, StreamConfig config) {
        validate(config);
        auto& e = endpoint(id);
        if (e.state == StreamState::Unbound) bind(id, TransportAddress::ipv4({192, 0, 2, 1}, 0));
        if (e.state != StreamState::Bound) throw std::logic_error("stream cannot connect");
        e.config = config;
        e.remote = remote;
        e.connect_at = now_ + config.connect_delay;
        e.deadline = now_ + config.connect_timeout;
        e.state = StreamState::Connecting;
        advance_to(now_);  // zero-delay connect is immediately observable
    }
    void complete_connect(std::size_t id) {
        auto& e = endpoint(id);
        auto it = listeners_.find(*e.remote);
        if (e.config.outcome == ConnectOutcome::Refuse || it == listeners_.end()) {
            e.state = StreamState::Refused;
            return;
        }
        auto& listener = endpoint(it->second);
        if (listener.accepted.size() >= listener.backlog) {
            e.state = StreamState::Refused;
            return;
        }
        const auto other = create();
        auto& p = endpoint(other);
        p.local = e.remote;
        p.remote = e.local;
        p.peer = id;
        p.config = e.config;
        p.state = StreamState::Connected;
        p.last_delivery = now_;
        e.peer = other;
        e.state = StreamState::Connected;
        e.last_delivery = now_;
        listener.accepted.push_back(other);
    }
    std::size_t write(std::size_t id, ByteSpan bytes) {
        auto& e = endpoint(id);
        if (e.state != StreamState::Connected || e.write_closed)
            throw std::logic_error("stream is not writable");
        auto& p = endpoint(*e.peer);
        if (p.state == StreamState::Closed || p.state == StreamState::Reset) {
            reset(id);
            throw std::logic_error("stream peer closed");
        }
        const auto n = std::min({bytes.size(), e.config.max_write, e.config.capacity - p.buffered});
        if (n == 0) return 0;
        Duration jitter{};
        if (e.config.jitter > Duration::zero())
            jitter = Duration{static_cast<Duration::rep>(
                rng_.next() % static_cast<std::uint64_t>(e.config.jitter.count()))};
        e.last_delivery = std::max(e.last_delivery, now_ + e.config.latency + jitter);
        p.incoming.push_back({e.last_delivery, Bytes(bytes.begin(), bytes.begin() + n), 0});
        p.buffered += n;
        return n;
    }
    StreamRead read(std::size_t id, std::size_t maximum) {
        auto& e = endpoint(id);
        if (maximum == 0) throw std::invalid_argument("zero stream read size");
        if (e.state == StreamState::Reset) return {StreamRead::Kind::Reset, {}};
        if (e.state != StreamState::Connected) throw std::logic_error("stream is not readable");
        StreamRead out;
        maximum = std::min(maximum, e.config.max_read);
        while (!e.incoming.empty() && e.incoming.front().at <= now_ && out.bytes.size() < maximum) {
            auto& c = e.incoming.front();
            const auto n = std::min(maximum - out.bytes.size(), c.bytes.size() - c.offset);
            out.bytes.insert(out.bytes.end(), c.bytes.begin() + c.offset,
                             c.bytes.begin() + c.offset + n);
            c.offset += n;
            e.buffered -= n;
            if (c.offset == c.bytes.size()) e.incoming.pop_front();
        }
        if (!out.bytes.empty())
            out.kind = StreamRead::Kind::Data;
        else if (e.incoming.empty() && e.fin_at && *e.fin_at <= now_)
            out.kind = StreamRead::Kind::Eof;
        return out;
    }
    void shutdown_write(std::size_t id) {
        auto& e = endpoint(id);
        if (e.state != StreamState::Connected) throw std::logic_error("stream not connected");
        finish_write(e);
    }
    // Connected endpoints always have a valid, stable peer ID. Cleanup uses
    // these helpers after state validation and must not call throwing APIs.
    void finish_write(Endpoint& e) noexcept {
        if (e.write_closed) return;
        e.write_closed = true;
        endpoints_[*e.peer].fin_at = std::max(now_ + e.config.latency, e.last_delivery);
    }
    void reset(std::size_t id) {
        auto& e = endpoint(id);
        if (e.state != StreamState::Connected && e.state != StreamState::Reset)
            throw std::logic_error("reset requires a connected stream");
        reset_endpoint(e);
    }
    void reset_endpoint(Endpoint& e) noexcept {
        auto clear = [](Endpoint& p) {
            p.state = StreamState::Reset;
            p.incoming.clear();
            p.buffered = 0;
            p.fin_at.reset();
        };
        if (e.peer && endpoints_[*e.peer].state != StreamState::Closed) clear(endpoints_[*e.peer]);
        clear(e);
    }
    void close(std::size_t id) noexcept {
        // IDs are allocated internally and never removed from endpoints_.
        auto& e = endpoints_[id];
        if (e.state == StreamState::Closed) return;
        if (e.state == StreamState::Listening) {
            listeners_.erase(*e.local);
            // Children not handed to accept() have no owner: abort them.
            while (!e.accepted.empty()) {
                const auto child = e.accepted.front();
                e.accepted.pop_front();
                reset_endpoint(endpoints_[child]);
                close(child);
            }
        } else if (e.state == StreamState::Connected) {
            finish_write(e);
        }
        if (e.local) {
            auto it = bound_.find(*e.local);
            if (it != bound_.end() && it->second == id) bound_.erase(it);
        }
        e.incoming.clear();
        e.buffered = 0;
        e.state = StreamState::Closed;
    }
    TimePoint now_{};
    detail::Xorshift64 rng_;
    std::deque<Endpoint> endpoints_;  // stable endpoint references during accept
    std::map<TransportAddress, std::size_t> bound_, listeners_;
    std::uint16_t next_port_ = 49152;
};

class SimStreamSocket {
public:
    explicit SimStreamSocket(SimStreamNetwork& net) : net_(&net), id_(net.create()) {}
    ~SimStreamSocket() { close(); }
    SimStreamSocket(const SimStreamSocket&) = delete;
    SimStreamSocket& operator=(const SimStreamSocket&) = delete;
    SimStreamSocket(SimStreamSocket&& o) noexcept
        : net_(std::exchange(o.net_, nullptr)), id_(o.id_) {}
    SimStreamSocket& operator=(SimStreamSocket&& o) noexcept {
        if (this != &o) {
            close();
            net_ = std::exchange(o.net_, nullptr);
            id_ = o.id_;
        }
        return *this;
    }
    TransportAddress bind(TransportAddress address) {
        network().bind(id_, address);
        return local_addr();
    }
    void listen(std::size_t backlog = 16) {
        auto& e = network().endpoint(id_);
        if (e.state != StreamState::Bound || backlog == 0)
            throw std::logic_error("listen requires a bound socket and positive backlog");
        e.backlog = backlog;
        e.state = StreamState::Listening;
        net_->listeners_[*e.local] = id_;
    }
    void connect(TransportAddress remote, StreamConfig config = {}) {
        network().connect(id_, remote, config);
    }
    [[nodiscard]] std::optional<SimStreamSocket> accept() {
        auto& e = network().endpoint(id_);
        if (e.state != StreamState::Listening) throw std::logic_error("socket is not listening");
        if (e.accepted.empty()) return std::nullopt;
        auto id = e.accepted.front();
        e.accepted.pop_front();
        return SimStreamSocket(*net_, id);
    }
    [[nodiscard]] StreamState state() const {
        return net_ ? net_->endpoint(id_).state : StreamState::Closed;
    }
    [[nodiscard]] TransportAddress local_addr() const {
        return network().endpoint(id_).local.value();
    }
    [[nodiscard]] TransportAddress peer_addr() const {
        return network().endpoint(id_).remote.value();
    }
    std::size_t write(ByteSpan bytes) { return network().write(id_, bytes); }
    [[nodiscard]] StreamRead read(std::size_t maximum = 65536) {
        return network().read(id_, maximum);
    }
    void shutdown_write() { network().shutdown_write(id_); }
    void reset() { network().reset(id_); }
    void close() noexcept {
        if (net_) {
            net_->close(id_);
            net_ = nullptr;
        }
    }

private:
    SimStreamSocket(SimStreamNetwork& net, std::size_t id) : net_(&net), id_(id) {}
    SimStreamNetwork& network() const {
        if (!net_) throw std::logic_error("closed/moved-from stream socket");
        return *net_;
    }
    SimStreamNetwork* net_;
    std::size_t id_;
};

}  // namespace byoio::netsim
