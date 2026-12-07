// Incremental TURN framing for TCP/TLS (RFC 8656 section 12.6).
#pragma once
#include <algorithm>
#include <deque>
#include <stdexcept>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
namespace byoio::turn {
class StreamDecoder {
public:
    template <class Deliver>
    core::result<void, core::Error> feed(core::ByteSpan input, Deliver&& deliver) {
        if (ended_) return error("stream already ended");
        while (!input.empty()) {
            const auto wanted = target_ - partial_.size();
            const auto n = std::min(wanted, input.size());
            partial_.insert(partial_.end(), input.begin(), input.begin() + n);
            input = input.subspan(n);
            if (partial_.size() != target_) continue;
            if (target_ == 4) {
                const auto first = u16(0), len = u16(2);
                channel_ = first >= 0x4000;
                if (channel_)
                    target_ = (4u + len + 3u) & ~std::size_t(3);
                else {
                    if ((first & 0xc000) || (len & 3)) return fail("invalid STUN stream header");
                    target_ = 20u + len;
                }
                if (partial_.size() != target_) continue;
            }
            if (!channel_ && (partial_[4] != std::byte{0x21} || partial_[5] != std::byte{0x12} ||
                              partial_[6] != std::byte{0xa4} || partial_[7] != std::byte{0x42}))
                return fail("invalid STUN cookie");
            // A frame in the reserved channel range, 0x5000 through 0xFFFF,
            // is dropped by its complete, padded length: not delivered, and
            // not an error that ends the stream, because RFC 8656 §12.6 says
            // such a message is "silently discarded". The range reaches the
            // top of the 16 bits, so a first byte of 0x80 or above, which is
            // neither STUN nor a channel, is dropped the same way.
            if (!channel_ || u16(0) <= 0x4fff) {
                auto r = deliver(core::to_span(partial_));
                if (!r) {
                    ended_ = true;
                    return r;
                }
            }
            partial_.clear();
            target_ = 4;
        }
        return {};
    }
    core::result<void, core::Error> finish() {
        if (ended_) return error("stream already ended");
        ended_ = true;
        if (!partial_.empty()) return error("truncated TURN frame");
        return {};
    }
    std::size_t buffered() const noexcept { return partial_.size(); }

private:
    static core::Error error(const char* s) { return {core::ErrorCategory::Parse, 0, s}; }
    core::result<void, core::Error> fail(const char* s) {
        ended_ = true;
        return error(s);
    }
    std::uint16_t u16(std::size_t p) const {
        return static_cast<std::uint16_t>((std::to_integer<unsigned>(partial_[p]) << 8) |
                                          std::to_integer<unsigned>(partial_[p + 1]));
    }
    core::Bytes partial_;
    std::size_t target_ = 4;
    bool channel_ = false, ended_ = false;
};
// Retains unsent tails when a stream accepts only part of an outbound frame.
class StreamWriteQueue {
public:
    explicit StreamWriteQueue(std::size_t capacity = std::size_t{1024} * 1024)
        : capacity_(capacity) {}
    core::result<void, core::Error> push(core::Bytes bytes) {
        if (bytes.size() > capacity_ - size_)
            return core::Error{core::ErrorCategory::Buffer, 0, "stream queue full"};
        size_ += bytes.size();
        if (!bytes.empty()) frames_.push_back(std::move(bytes));
        return {};
    }
    core::ByteSpan front() const {
        return frames_.empty() ? core::ByteSpan{} : core::to_span(frames_.front()).subspan(offset_);
    }
    void consume(std::size_t n) {
        if (n > front().size()) throw std::out_of_range("stream queue consume");
        size_ -= n;
        offset_ += n;
        if (!frames_.empty() && offset_ == frames_.front().size()) {
            frames_.pop_front();
            offset_ = 0;
        }
    }
    std::size_t size() const noexcept { return size_; }

private:
    std::deque<core::Bytes> frames_;
    std::size_t capacity_, size_ = 0, offset_ = 0;
};
}  // namespace byoio::turn
