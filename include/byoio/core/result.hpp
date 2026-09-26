// byoio::core — result<T, E>: a minimal std::expected-like type.
//
// C++20 lacks std::expected (added in C++23); this is a small, correct
// subset so the codebase is forward-compatible to a future one-line swap.
// Constraints intentionally kept simple:
//   * E must be default-constructible (Error is).
//   * T and E must be distinct types (true for all our usages).
//
// The Protocol concept's handle_*/close return result<void, Error>, and
// poll_* return std::optional<T>; decoders return result<T, Error>.
#pragma once

#include <cassert>
#include <optional>
#include <type_traits>
#include <utility>

#include "byoio/core/error.hpp"

namespace byoio::core {

// Tag type to explicitly construct an error result.
struct unexpect_t {};
inline constexpr unexpect_t unexpect{};

template <class E>
class unexpected {
public:
    using error_type = E;
    unexpected() = default;
    explicit unexpected(E e) : err_(std::move(e)) {}
    const E& error() const& noexcept { return err_; }
    E& error() & noexcept { return err_; }
    E&& error() && noexcept { return std::move(err_); }

private:
    E err_;
};

template <class E>
unexpected(E) -> unexpected<E>;

// Primary template (defined below); `void` is partially specialized first.
template <class T, class E>
class result;

// ---- result<void, E> ----
template <class E>
class result<void, E> {
public:
    using value_type = void;
    using error_type = E;

    result() noexcept : ok_(true) {}
    result(unexpect_t, E e) : ok_(false), err_(std::move(e)) {}
    result(unexpected<E> u) : ok_(false), err_(std::move(u).error()) {}
    // Implicit from an error value for ergonomic `return Error{...}`.
    result(E e) : ok_(false), err_(std::move(e)) {}

    bool has_value() const noexcept { return ok_; }
    explicit operator bool() const noexcept { return ok_; }

    void value() const noexcept { assert(ok_ && "result: value() on error"); }
    void operator*() const noexcept { assert(ok_ && "result: operator* on error"); }

    const E& error() const& noexcept {
        assert(!ok_ && "result: error() on success");
        return err_;
    }
    E& error() & noexcept {
        assert(!ok_ && "result: error() on success");
        return err_;
    }
    E&& error() && noexcept {
        assert(!ok_ && "result: error() on success");
        return std::move(err_);
    }

    template <class F>
    auto map_error(F&& f) && {
        using G = std::invoke_result_t<F, E&&>;
        if (ok_) return result<void, G>{};
        return result<void, G>{unexpect, std::forward<F>(f)(std::move(err_))};
    }

private:
    bool ok_;
    E err_;
};

// ---- result<T, E> (T != void) ----
template <class T, class E>
class result {
    static_assert(!std::is_same_v<T, E>, "byoio::result<T,E> requires distinct T and E");

public:
    using value_type = T;
    using error_type = E;

    result(T v) : ok_(true), val_(std::move(v)) {}
    // Converting constructor: accepts anything implicitly convertible to T
    // (e.g. a variant alternative being returned into result<Variant, E>).
    template <class U, std::enable_if_t<std::is_convertible_v<U&&, T> &&
                                            !std::is_same_v<std::remove_cvref_t<U>, T>,
                                        int> = 0>
    result(U&& v) : ok_(true), val_(std::forward<U>(v)) {}
    result(unexpect_t, E e) : ok_(false), err_(std::move(e)) {}
    result(unexpected<E> u) : ok_(false), err_(std::move(u).error()) {}
    result(E e) : ok_(false), err_(std::move(e)) {}

    bool has_value() const noexcept { return ok_; }
    explicit operator bool() const noexcept { return ok_; }

    T& value() & {
        assert(ok_ && "result: value() on error");
        return *val_;
    }
    const T& value() const& {
        assert(ok_ && "result: value() on error");
        return *val_;
    }
    T&& value() && {
        assert(ok_ && "result: value() on error");
        return std::move(*val_);
    }
    T& operator*() & {
        assert(ok_ && "result: operator* on error");
        return *val_;
    }
    const T& operator*() const& {
        assert(ok_ && "result: operator* on error");
        return *val_;
    }

    const E& error() const& noexcept {
        assert(!ok_ && "result: error() on success");
        return err_;
    }
    E& error() & noexcept {
        assert(!ok_ && "result: error() on success");
        return err_;
    }
    E&& error() && noexcept {
        assert(!ok_ && "result: error() on success");
        return std::move(err_);
    }

    template <class F>
    auto map(F&& f) & {
        using U = std::invoke_result_t<F, T&>;
        if (ok_) return result<U, E>{std::forward<F>(f)(*val_)};
        return result<U, E>{unexpect, err_};
    }
    template <class F>
    auto map(F&& f) && {
        using U = std::invoke_result_t<F, T&&>;
        if (ok_) return result<U, E>{std::forward<F>(f)(std::move(*val_))};
        return result<U, E>{unexpect, std::move(err_)};
    }

    template <class F>
    auto and_then(F&& f) & {
        using R = std::invoke_result_t<F, T&>;
        if (ok_) return std::forward<F>(f)(*val_);
        return R{unexpect, err_};
    }
    template <class F>
    auto and_then(F&& f) && {
        using R = std::invoke_result_t<F, T&&>;
        if (ok_) return std::forward<F>(f)(std::move(*val_));
        return R{unexpect, std::move(err_)};
    }

private:
    bool ok_;
    // val_ is engaged when ok_; err_ is always constructed (E must be
    // default-constructible) which keeps the type small and simple.
    std::optional<T> val_;
    E err_;
};

}  // namespace byoio::core
