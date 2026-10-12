// OpenSSL memory-BIO TLS engine: the caller moves ciphertext over its stream.
// SSL_CTX is borrowed and must outlive this object. Configure trust/certificates
// on that context; client mode requires peer verification and a DNS hostname.
#pragma once
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>

#include "byoio/core/bytes.hpp"
namespace byoio::transport {
class TlsStream {
public:
    enum class State { Handshaking, Open, Closing, Closed, Failed };
    TlsStream(SSL_CTX* context, bool server, const std::string& hostname = {}) {
        if (!context) throw std::invalid_argument("null TLS context");
        ssl_ = SSL_new(context);
        if (!ssl_) throw std::runtime_error("SSL_new failed");
        auto* in = BIO_new(BIO_s_mem());
        auto* out = BIO_new(BIO_s_mem());
        if (!in || !out) {
            BIO_free(in);
            BIO_free(out);
            SSL_free(ssl_);
            throw std::runtime_error("BIO_new failed");
        }
        BIO_set_mem_eof_return(in, -1);
        SSL_set_bio(ssl_, in, out);
        if (SSL_get_min_proto_version(ssl_) < TLS1_2_VERSION)
            SSL_set_min_proto_version(ssl_, TLS1_2_VERSION);
        if (server)
            SSL_set_accept_state(ssl_);
        else {
            if (hostname.empty() || !(SSL_get_verify_mode(ssl_) & SSL_VERIFY_PEER) ||
                SSL_set_tlsext_host_name(ssl_, hostname.c_str()) != 1 ||
                SSL_set1_host(ssl_, hostname.c_str()) != 1) {
                SSL_free(ssl_);
                throw std::invalid_argument("TLS client needs verified hostname");
            }
            SSL_set_connect_state(ssl_);
        }
    }
    ~TlsStream() { SSL_free(ssl_); }
    TlsStream(const TlsStream&) = delete;
    TlsStream& operator=(const TlsStream&) = delete;
    State state() const noexcept { return state_; }
    // Bound ciphertext retained by the engine; pump between feeds.
    bool feed(core::ByteSpan bytes) {
        if (state_ == State::Failed ||
            bytes.size() > capacity - BIO_ctrl_pending(SSL_get_rbio(ssl_)))
            return false;
        return BIO_write(SSL_get_rbio(ssl_), bytes.data(), static_cast<int>(bytes.size())) ==
               static_cast<int>(bytes.size());
    }
    void handshake() {
        if (state_ != State::Handshaking) return;
        ERR_clear_error();
        const int r = SSL_do_handshake(ssl_);
        if (r == 1)
            state_ = State::Open;
        else
            check(r);
    }
    // On WANT_READ/WANT_WRITE returns zero. Retry with the same plaintext;
    // moving-buffer mode permits its address to change between retries.
    std::size_t write(core::ByteSpan bytes) {
        if (state_ != State::Open || bytes.empty() ||
            BIO_ctrl_pending(SSL_get_wbio(ssl_)) >= capacity)
            return 0;
        SSL_set_mode(ssl_, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        std::size_t n = 0;
        ERR_clear_error();
        const int r =
            SSL_write_ex(ssl_, bytes.data(), std::min(bytes.size(), std::size_t(16384)), &n);
        if (r != 1) check(r);
        return n;
    }
    core::Bytes read() {
        if (state_ != State::Open && state_ != State::Closing) return {};
        core::Bytes bytes(16384);
        std::size_t n = 0;
        ERR_clear_error();
        const int r = SSL_read_ex(ssl_, bytes.data(), bytes.size(), &n);
        if (r != 1) check(r);
        bytes.resize(n);
        return bytes;
    }
    core::Bytes drain_ciphertext() {
        auto* bio = SSL_get_wbio(ssl_);
        core::Bytes bytes(BIO_ctrl_pending(bio));
        if (!bytes.empty()) {
            const int n = BIO_read(bio, bytes.data(), static_cast<int>(bytes.size()));
            bytes.resize(n > 0 ? n : 0);
        }
        return bytes;
    }
    void shutdown() {
        if (state_ != State::Open && state_ != State::Closing && state_ != State::Closed) return;
        ERR_clear_error();
        const int r = SSL_shutdown(ssl_);
        if (r == 1)
            state_ = State::Closed;
        else if (r == 0)
            state_ = State::Closing;
        else
            check(r);
    }
    // Report socket EOF and return any remaining plaintext (do not drop it).
    // Keep calling read() until empty; missing close_notify is a TLS failure.
    core::Bytes transport_eof() {
        BIO_set_mem_eof_return(SSL_get_rbio(ssl_), 0);
        if (state_ == State::Handshaking)
            handshake();
        else if (state_ == State::Open || state_ == State::Closing)
            return read();
        return {};
    }

private:
    void check(int r) {
        const int e = SSL_get_error(ssl_, r);
        if (e == SSL_ERROR_ZERO_RETURN)
            state_ = State::Closed;
        else if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
            state_ = State::Failed;
    }
    static constexpr std::size_t capacity = std::size_t{256} * 1024;
    SSL* ssl_ = nullptr;
    State state_ = State::Handshaking;
};
}  // namespace byoio::transport
