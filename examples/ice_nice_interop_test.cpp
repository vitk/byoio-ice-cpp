// ice-nice-interop-test — external interop test against a real libnice agent.
//
// libnice is used purely as an external interop test partner (not a build
// dependency, per the ICE plan's "build natively vs. wrap a dependency"
// decision): this test spawns libnice's own `sdp-example` example binary
// (ships with libnice >= 0.1.14; build it from libnice's `examples/`
// directory with `gcc -o sdp-example sdp-example.c $(pkg-config --cflags
// --libs nice)`) as a subprocess, exchanges RFC 8839 SDP fragments with it
// over its stdin/stdout, and drives our own IceAgent + CandidateGatherer
// (host-only, loopback) to converge with it.
//
// sdp-example's protocol (see libnice's examples/sdp-example.c):
//   argv[1] = "0" (controlled) or "1" (controlling); we always spawn it as
//   controlled ("0") so this test's IceAgent is controlling.
//   On stdout, after gathering, it prints a full SDP document followed by
//   "Copy the following line to remote client:" and a base64-encoded
//   one-line copy of that same SDP.
//   On stdin, it expects a single line: a base64-encoded SDP containing our
//   ice-ufrag/ice-pwd/candidate attributes.
//
// This test cannot be verified in an environment without libnice installed
// (`BYOIO_NICE_AGENT` unset and no `sdp-example` on PATH): it SKIPs (ctest
// exit code 77, the same convention turn_coturn_test uses) rather than
// failing, so it's safe to register unconditionally.
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/ice/sdp_candidate.hpp"
#include "byoio/transport/blocking_udp.hpp"

using namespace byoio::core;
using namespace byoio::ice;
using namespace byoio::transport;

namespace {

int fail(const std::string& msg) {
    std::fprintf(stderr, "ice-nice-interop FAIL: %s\n", msg.c_str());
    return 1;
}

int skip(const std::string& msg) {
    std::printf("ice-nice-interop SKIP: %s\n", msg.c_str());
    return 77;  // ctest convention for "skipped" (mirrors turn_coturn_test)
}

// ---- minimal base64 (RFC 4648, no line wrapping) ----

std::string base64_encode(const std::string& in) {
    static const char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    std::size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        const std::uint32_t n = (static_cast<std::uint8_t>(in[i]) << 16) |
                                (static_cast<std::uint8_t>(in[i + 1]) << 8) |
                                static_cast<std::uint8_t>(in[i + 2]);
        out += kTable[(n >> 18) & 0x3F];
        out += kTable[(n >> 12) & 0x3F];
        out += kTable[(n >> 6) & 0x3F];
        out += kTable[n & 0x3F];
    }
    const std::size_t rem = in.size() - i;
    if (rem == 1) {
        const std::uint32_t n = static_cast<std::uint8_t>(in[i]) << 16;
        out += kTable[(n >> 18) & 0x3F];
        out += kTable[(n >> 12) & 0x3F];
        out += "==";
    } else if (rem == 2) {
        const std::uint32_t n =
            (static_cast<std::uint8_t>(in[i]) << 16) | (static_cast<std::uint8_t>(in[i + 1]) << 8);
        out += kTable[(n >> 18) & 0x3F];
        out += kTable[(n >> 12) & 0x3F];
        out += kTable[(n >> 6) & 0x3F];
        out += "=";
    }
    return out;
}

int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::string base64_decode(std::string_view in) {
    std::string out;
    int vals[4];
    int n = 0;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        const int v = base64_value(c);
        if (v < 0) continue;
        vals[n++] = v;
        if (n == 4) {
            out += static_cast<char>((vals[0] << 2) | (vals[1] >> 4));
            out += static_cast<char>(((vals[1] & 0xF) << 4) | (vals[2] >> 2));
            out += static_cast<char>(((vals[2] & 0x3) << 6) | vals[3]);
            n = 0;
        }
    }
    if (n == 2) {
        out += static_cast<char>((vals[0] << 2) | (vals[1] >> 4));
    } else if (n == 3) {
        out += static_cast<char>((vals[0] << 2) | (vals[1] >> 4));
        out += static_cast<char>(((vals[1] & 0xF) << 4) | (vals[2] >> 2));
    }
    return out;
}

// ---- subprocess with bidirectional pipes ----

struct Subprocess {
    pid_t pid = -1;
    int stdin_fd = -1;   // write end (parent -> child stdin)
    int stdout_fd = -1;  // read end (child stdout -> parent)

    Subprocess() = default;
    Subprocess(const Subprocess&) = delete;
    Subprocess& operator=(const Subprocess&) = delete;
    Subprocess(Subprocess&& o) noexcept : pid(o.pid), stdin_fd(o.stdin_fd), stdout_fd(o.stdout_fd) {
        o.pid = -1;
        o.stdin_fd = -1;
        o.stdout_fd = -1;
    }
    Subprocess& operator=(Subprocess&&) = delete;
    ~Subprocess() {
        if (stdin_fd >= 0) ::close(stdin_fd);
        if (stdout_fd >= 0) ::close(stdout_fd);
        if (pid > 0) {
            ::kill(pid, SIGTERM);
            int status = 0;
            ::waitpid(pid, &status, 0);
        }
    }
};

std::optional<Subprocess> spawn(const std::vector<std::string>& argv) {
    int in_pipe[2];   // parent writes in_pipe[1] -> child reads in_pipe[0] (child stdin)
    int out_pipe[2];  // child writes out_pipe[1] -> parent reads out_pipe[0] (child stdout)
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) return std::nullopt;

    const pid_t pid = ::fork();
    if (pid < 0) return std::nullopt;
    if (pid == 0) {
        // Child: wire up stdin/stdout, exec.
        ::dup2(in_pipe[0], STDIN_FILENO);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        std::_Exit(127);  // exec failed
    }
    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    Subprocess proc;
    proc.pid = pid;
    proc.stdin_fd = in_pipe[1];
    proc.stdout_fd = out_pipe[0];
    return proc;
}

// Reads from `fd` (buffering partial lines in `buf`) until a line satisfying
// `pred` is found or `deadline` passes.
std::optional<std::string> read_line_until(int fd, std::string& buf, TimePoint deadline,
                                           const std::function<bool(const std::string&)>& pred) {
    while (true) {
        std::size_t nl = buf.find('\n');
        while (nl != std::string::npos) {
            std::string line = buf.substr(0, nl);
            buf.erase(0, nl + 1);
            if (pred(line)) return line;
            nl = buf.find('\n');
        }
        auto now = Clock::now();
        if (now >= deadline) return std::nullopt;
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        auto wait_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        if (wait_ms > std::chrono::milliseconds(200)) wait_ms = std::chrono::milliseconds(200);
        const int r = ::poll(&pfd, 1, static_cast<int>(wait_ms.count()));
        if (r < 0) {
            if (errno == EINTR) continue;
            return std::nullopt;
        }
        if (r == 0 || !(pfd.revents & POLLIN)) continue;
        char tmp[4096];
        const ssize_t n = ::read(fd, tmp, sizeof(tmp));
        if (n <= 0) return std::nullopt;
        buf.append(tmp, static_cast<std::size_t>(n));
    }
}

// Extracts the first "a=ice-ufrag:"/"a=ice-pwd:" value and every
// "a=candidate:" line from a (possibly multi-line) SDP blob. Deliberately
// simple line-scanning, not a general SDP parser (out of this library's
// scope -- see sdp_candidate.hpp's file comment).
struct RemoteSdp {
    std::string ufrag;
    std::string pwd;
    std::vector<std::string> candidate_lines;
};

RemoteSdp extract_remote_sdp(const std::string& sdp) {
    RemoteSdp out;
    std::size_t pos = 0;
    while (pos < sdp.size()) {
        std::size_t eol = sdp.find('\n', pos);
        std::string line =
            (eol == std::string::npos) ? sdp.substr(pos) : sdp.substr(pos, eol - pos);
        while (!line.empty() && (line.back() == '\r')) line.pop_back();
        if (line.rfind("a=ice-ufrag:", 0) == 0) {
            out.ufrag = line.substr(std::strlen("a=ice-ufrag:"));
        } else if (line.rfind("a=ice-pwd:", 0) == 0) {
            out.pwd = line.substr(std::strlen("a=ice-pwd:"));
        } else if (line.rfind("a=candidate:", 0) == 0) {
            out.candidate_lines.push_back(line);
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    return out;
}

// Finds an executable candidate for the libnice sdp-example binary:
// BYOIO_NICE_AGENT env var if set, else "sdp-example" resolved via PATH.
std::optional<std::string> find_nice_agent() {
    if (const char* env = std::getenv("BYOIO_NICE_AGENT")) {
        if (::access(env, X_OK) == 0) return std::string(env);
        return std::nullopt;
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env) return std::nullopt;
    std::string path(path_env);
    std::size_t start = 0;
    while (start <= path.size()) {
        const std::size_t colon = path.find(':', start);
        const std::string dir =
            colon == std::string::npos ? path.substr(start) : path.substr(start, colon - start);
        const std::string candidate = dir.empty() ? "sdp-example" : dir + "/sdp-example";
        if (::access(candidate.c_str(), X_OK) == 0) return candidate;
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return std::nullopt;
}

}  // namespace

int main() {
    auto agent_bin = find_nice_agent();
    if (!agent_bin) {
        return skip(
            "libnice's sdp-example binary not found; set BYOIO_NICE_AGENT to its path "
            "(build it from libnice's examples/sdp-example.c) or add it to PATH");
    }

    // Spawn libnice as the controlled side; our IceAgent is controlling.
    auto proc = spawn({*agent_bin, "0"});
    if (!proc) return fail("failed to spawn libnice sdp-example subprocess");

    const auto deadline = Clock::now() + std::chrono::seconds(15);

    // 1. Read libnice's base64 SDP line (the line right after "Copy the
    //    following line to remote client:").
    std::string out_buf;
    bool saw_marker = false;
    auto matched =
        read_line_until(proc->stdout_fd, out_buf, deadline, [&](const std::string& line) {
            if (line.find("Copy the following line") != std::string::npos) {
                saw_marker = true;
                return false;
            }
            if (saw_marker) {
                // The example prints a leading space before the payload.
                std::string trimmed = line;
                while (!trimmed.empty() && trimmed.front() == ' ') trimmed.erase(trimmed.begin());
                return !trimmed.empty();
            }
            return false;
        });
    if (!matched) return fail("timed out waiting for libnice's local SDP line");
    std::string b64 = *matched;
    while (!b64.empty() && b64.front() == ' ') b64.erase(b64.begin());
    const std::string remote_sdp_text = base64_decode(b64);
    const RemoteSdp remote_sdp = extract_remote_sdp(remote_sdp_text);
    if (remote_sdp.ufrag.empty() || remote_sdp.pwd.empty() || remote_sdp.candidate_lines.empty()) {
        return fail("could not extract ice-ufrag/ice-pwd/candidate from libnice's SDP");
    }
    std::printf("ice-nice-interop: libnice ufrag=%s, %zu candidate(s)\n", remote_sdp.ufrag.c_str(),
                remote_sdp.candidate_lines.size());

    std::vector<Candidate> remote_candidates;
    for (const auto& line : remote_sdp.candidate_lines) {
        auto parsed = parse_candidate_attribute(line);
        if (!parsed) {
            return fail("failed to parse a libnice candidate line: " + line);
        }
        remote_candidates.push_back(parsed.value());
    }

    // 2. Gather our own host candidate (loopback-only; no STUN/TURN needed
    //    for an on-host interop test) and build our own minimal SDP.
    UdpSocket sock;
    sock.open(Family::IPv4);
    sock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));

    GatherConfig gcfg;
    gcfg.include_loopback = true;
    CandidateGatherer<> gatherer{gcfg};
    (void)gatherer.handle_write(start_gathering());
    (void)gatherer.poll_event();
    (void)gatherer.handle_write(supply_interfaces({InterfaceAddress{sock.local_addr()}}));
    std::optional<Candidate> local_host;
    while (auto ev = gatherer.poll_read()) {
        if (ev->kind == GatheredCandidate::Kind::Candidate) local_host = ev->candidate;
    }
    if (!local_host) return fail("gathering produced no local host candidate");

    IceAgentConfig cfg;
    cfg.local = {"byoiouf", "byoiopwdxxxxxxxxxxxxxxxx"};
    cfg.remote = {remote_sdp.ufrag, remote_sdp.pwd};
    cfg.role = IceRole::Controlling;
    cfg.tiebreaker = 0x1122334455667788ull;
    cfg.trickle = true;

    std::string local_sdp =
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
        "m=application 9 ICE/UDP\r\nc=IN IP4 127.0.0.1\r\n"
        "a=ice-ufrag:" +
        cfg.local.ufrag + "\r\na=ice-pwd:" + cfg.local.pwd + "\r\n" +
        format_candidate_attribute(*local_host) + "\r\n";
    const std::string local_b64 = base64_encode(local_sdp) + "\n";
    if (::write(proc->stdin_fd, local_b64.data(), local_b64.size()) < 0) {
        return fail("failed to write our SDP to libnice's stdin");
    }

    IceAgent<> agent{cfg};
    (void)agent.handle_write(start_ice_checks());
    (void)agent.handle_write(add_local_candidate(*local_host));
    for (auto& c : remote_candidates) (void)agent.handle_write(add_remote_candidate(c));
    (void)agent.handle_write(local_candidates_done());
    (void)agent.handle_write(remote_candidates_done());

    bool completed = false;
    bool failed_ice = false;
    auto drain = [&]() {
        while (auto o = agent.poll_write()) sock.sendto(o->to, to_span(o->bytes));
        while (auto ev = agent.poll_read()) {
            if (ev->kind == IceAgentEvent::Kind::Nominated) {
                std::printf("ice-nice-interop: nominated component %u -> %s\n", ev->component,
                            format_address(ev->remote).c_str());
            } else if (ev->kind == IceAgentEvent::Kind::Completed) {
                completed = true;
            } else if (ev->kind == IceAgentEvent::Kind::Failed) {
                failed_ice = true;
            }
        }
    };
    drain();

    while (!completed && !failed_ice && Clock::now() < deadline) {
        const auto now = Clock::now();
        (void)agent.handle_timeout(now);
        drain();
        TimePoint wake = deadline;
        if (auto t = agent.poll_timeout(); t && *t < wake) wake = *t;
        auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(wake - Clock::now());
        if (wait < std::chrono::milliseconds(0)) wait = std::chrono::milliseconds(0);
        if (wait > std::chrono::milliseconds(50)) wait = std::chrono::milliseconds(50);
        if (sock.wait_readable(wait)) {
            if (auto dg = sock.recvfrom(2048)) {
                (void)agent.handle_read(
                    IceInboundDatagram{sock.local_addr(), dg->first, std::move(dg->second)});
            }
        }
        drain();
    }

    if (failed_ice) return fail("IceAgent reported Failed");
    if (!completed) return fail("timed out waiting for ICE to Complete against libnice");

    std::printf("ice-nice-interop PASS: converged with libnice's sdp-example over loopback\n");
    return 0;
}
