#pragma once

#include <array>
#include <boost/asio.hpp>
#include <deque>
#include <functional>
#include <memory>
#include <stdexcept>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/stun/retx.hpp"

namespace async_example {
namespace asio = boost::asio;
using udp = asio::ip::udp;
using byoio::core::TransportAddress;

inline TransportAddress address(const udp::endpoint& ep) {
    if (ep.address().is_v4())
        return TransportAddress::ipv4(ep.address().to_v4().to_bytes(), ep.port());
    if (ep.address().to_v6().scope_id() != 0)
        throw std::invalid_argument(
            "scoped IPv6 addresses are not represented by TransportAddress");
    return TransportAddress::ipv6(ep.address().to_v6().to_bytes(), ep.port());
}
inline udp::endpoint endpoint(const TransportAddress& a) {
    if (a.family == byoio::core::Family::IPv4)
        return {asio::ip::address_v4(std::get<byoio::core::Ipv4>(a.ip).octets), a.port};
    return {asio::ip::address_v6(std::get<byoio::core::Ipv6>(a.ip).octets), a.port};
}
inline unsigned short port(const char* text) {
    std::size_t used = 0;
    const auto value = std::stoul(text, &used);
    if (text[used] != '\0' || value == 0 || value > 65535)
        throw std::invalid_argument("invalid port");
    return static_cast<unsigned short>(value);
}

// Example adapter, not installed library API. All calls and completions must run
// on the same io_context thread: Machine::now() is shared between instances.
template <class Machine>
class AsyncUdp : public std::enable_shared_from_this<AsyncUdp<Machine>> {
public:
    using Result = std::function<bool(typename Machine::rout_type)>;
    using Failure = std::function<void(std::string)>;
    AsyncUdp(asio::io_context& io, udp::endpoint local, Result result, Failure failure,
             Machine machine = {})
        : socket_(io, local),
          timer_(io),
          deadline_(io),
          machine_(std::move(machine)),
          result_(std::move(result)),
          failure_(std::move(failure)) {}
    udp::endpoint local_endpoint() const { return socket_.local_endpoint(); }
    bool stopped() const { return stopped_; }
    void start() {
        if (started_ || stopped_) return;
        started_ = true;
        receive();
    }
    void write(typename Machine::win_type cmd, udp::endpoint peer) {
        if (stopped_) return;
        peer_ = peer;
        Machine::now() = byoio::stun::Clock::now();
        auto r = machine_.handle_write(std::move(cmd));
        if (!r) {
            fail(r.error().message.value_or("protocol write failed"));
            return;
        }
        drive();
    }
    void expires_after(byoio::stun::Duration duration) {
        deadline_.expires_after(duration);
        deadline_.async_wait([self = this->shared_from_this()](auto ec) {
            if (!ec && !self->stopped_) self->fail("operation deadline exceeded");
        });
    }
    void stop() {
        if (stopped_) return;
        stopped_ = true;
        ++generation_;
        (void)machine_.close();
        timer_.cancel();
        deadline_.cancel();
        boost::system::error_code ignored;
        // Best-effort cleanup after stopping; close errors cannot restart I/O.
        // The error-code overload also works with Boost versions returning void.
        // NOLINTNEXTLINE(bugprone-unused-return-value)
        socket_.close(ignored);
        sends_.clear();
        queued_bytes_ = 0;
    }
    void fail(std::string message) {
        if (stopped_) return;
        stop();
        failure_(std::move(message));
    }

private:
    struct Packet {
        byoio::core::Bytes bytes;
        udp::endpoint to;
    };
    void receive() {
        socket_.async_receive_from(
            asio::buffer(input_), source_,
            [self = this->shared_from_this()](auto ec, std::size_t size) {
                if (self->stopped_) return;
                if (ec) {
                    if (ec == asio::error::message_size) {
                        self->receive();
                        return;
                    }
                    self->fail(ec.message());
                    return;
                }
                // Scoped IPv6 cannot be handed to the protocol's address model.
                if (self->source_.address().is_v6() && self->source_.address().to_v6().scope_id()) {
                    self->receive();
                    return;
                }
                Machine::now() = byoio::stun::Clock::now();
                auto r = self->machine_.handle_read(
                    {address(self->source_),
                     byoio::core::Bytes(self->input_.begin(), self->input_.begin() + size)});
                if (!r && r.error().category != byoio::core::ErrorCategory::Parse) {
                    self->fail(r.error().message.value_or("protocol read failed"));
                    return;
                }
                self->drive();
                if (!self->stopped_) self->receive();
            });
    }
    void drive() {
        while (auto out = machine_.poll_write()) {
            udp::endpoint to = peer_;
            if constexpr (requires { out->to; }) to = endpoint(out->to);
            if (out->bytes.size() > max_queue_bytes - queued_bytes_ || sends_.size() >= 256) {
                fail("outbound queue limit exceeded");
                return;
            }
            queued_bytes_ += out->bytes.size();
            sends_.push_back(std::make_shared<Packet>(Packet{std::move(out->bytes), to}));
        }
        while (auto event = machine_.poll_read()) {
            if (result_(std::move(*event))) {
                stop();
                return;
            }
            if (stopped_) return;
        }
        if (!sending_ && !sends_.empty()) send();
        // Cancellation alone cannot invalidate an already queued successful wait.
        const auto generation = ++generation_;
        timer_.cancel();
        if (auto next = machine_.poll_timeout()) {
            timer_.expires_at(*next);
            timer_.async_wait([self = this->shared_from_this(), generation](auto ec) {
                if (ec || self->stopped_ || generation != self->generation_) return;
                const auto now = byoio::stun::Clock::now();
                // Clients expose the clock as default_now() (their now() is
                // a per-instance member); servers still use a plain static.
                if constexpr (requires { Machine::default_now(); }) {
                    Machine::default_now() = now;
                } else {
                    Machine::now() = now;
                }
                auto r = self->machine_.handle_timeout(now);
                if (!r) {
                    self->fail(r.error().message.value_or("protocol timeout failed"));
                    return;
                }
                self->drive();
            });
        }
    }
    void send() {
        sending_ = true;
        auto packet = sends_.front();
        // Capture packet separately: stop() may clear the queue before completion.
        socket_.async_send_to(asio::buffer(packet->bytes), packet->to,
                              [self = this->shared_from_this(), packet](auto ec, std::size_t size) {
                                  if (self->stopped_) return;
                                  self->sending_ = false;
                                  if (ec || size != packet->bytes.size()) {
                                      self->fail(ec ? ec.message() : "short UDP send");
                                      return;
                                  }
                                  self->queued_bytes_ -= packet->bytes.size();
                                  self->sends_.pop_front();
                                  if (!self->sends_.empty()) self->send();
                              });
    }
    udp::socket socket_;
    asio::steady_timer timer_, deadline_;
    Machine machine_;
    Result result_;
    Failure failure_;
    std::array<std::byte, 65536> input_{};
    udp::endpoint source_, peer_;
    std::deque<std::shared_ptr<Packet>> sends_;
    static constexpr std::size_t max_queue_bytes = std::size_t{1024} * 1024;
    std::size_t queued_bytes_ = 0;
    std::uint64_t generation_ = 0;
    bool stopped_ = false, sending_ = false, started_ = false;
};
}  // namespace async_example
