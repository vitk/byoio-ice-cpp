// byoio::core — bounds-checked read cursor and append writer.
//
// Parsing never touches raw pointers directly; Cursor returns result<T,
// Error> on any overrun so malformed input becomes a parse error instead of
// undefined behavior.  Writer appends into an owned Bytes buffer.
#pragma once

#include <cstddef>
#include <cstdint>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"

namespace byoio::core {

class Cursor {
public:
    explicit Cursor(ByteSpan data) noexcept : data_(data) {}

    std::size_t remaining() const noexcept { return data_.size() - pos_; }
    std::size_t position() const noexcept { return pos_; }
    bool empty() const noexcept { return pos_ >= data_.size(); }
    ByteSpan remainder() const noexcept { return data_.subspan(pos_); }

    // The readers are deliberately not noexcept.  The overrun error owns its
    // message ("cursor read overrun" does not fit the 15-character small
    // buffer of libstdc++'s std::string, so returning it allocates there), and
    // an allocation failure has to escape as std::bad_alloc like every other
    // allocation in this library, not terminate the process.
    result<ByteSpan, Error> read_span(std::size_t n) {
        if (n > remaining()) {
            return Error{ErrorCategory::Buffer, 0, "cursor read overrun"};
        }
        ByteSpan out = data_.subspan(pos_, n);
        pos_ += n;
        return out;
    }

    result<std::uint8_t, Error> read_u8() {
        auto s = read_span(1);
        if (!s) return s.error();
        return static_cast<std::uint8_t>(s.value().front());
    }

    result<std::uint16_t, Error> read_be16() {
        auto s = read_span(2);
        if (!s) return s.error();
        return load_be16(as_u8(s.value().data()));
    }

    result<std::uint32_t, Error> read_be32() {
        auto s = read_span(4);
        if (!s) return s.error();
        return load_be32(as_u8(s.value().data()));
    }

    result<void, Error> skip(std::size_t n) {
        auto s = read_span(n);
        if (!s) return s.error();
        return {};
    }

private:
    ByteSpan data_;
    std::size_t pos_ = 0;
};

class Writer {
public:
    Writer() = default;
    explicit Writer(Bytes buf) : buf_(std::move(buf)) {}

    void write_u8(std::uint8_t v) { buf_.push_back(std::byte{v}); }

    void write_be16(std::uint16_t v) {
        std::byte tmp[2];
        store_be16(as_u8(tmp), v);
        buf_.insert(buf_.end(), tmp, tmp + 2);
    }

    void write_be32(std::uint32_t v) {
        std::byte tmp[4];
        store_be32(as_u8(tmp), v);
        buf_.insert(buf_.end(), tmp, tmp + 4);
    }

    void write_bytes(ByteSpan s) { buf_.insert(buf_.end(), s.begin(), s.end()); }
    void write_zeros(std::size_t n) { buf_.insert(buf_.end(), n, std::byte{0}); }

    // Pad with zero bytes until size() is a multiple of `boundary`.
    // A zero boundary is a programming error (modulo zero is UB).
    void pad_to(std::size_t boundary) {
        if (boundary == 0) return;  // degenerate: nothing to align to
        const auto rem = buf_.size() % boundary;
        if (rem != 0) write_zeros(boundary - rem);
    }

    std::size_t size() const noexcept { return buf_.size(); }
    const Bytes& bytes() const noexcept { return buf_; }
    Bytes& buffer() & noexcept { return buf_; }
    // Moving the writer out takes the buffer with it: `std::move(w).buffer()`
    // previously copied (the unref-qualified overload bound the rvalue to an
    // lvalue reference), charging every message encode and integrity append
    // a full extra buffer copy.
    Bytes&& buffer() && noexcept { return std::move(buf_); }
    ByteSpan span() const noexcept { return to_span(buf_); }

private:
    Bytes buf_;
};

}  // namespace byoio::core
