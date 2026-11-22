// Deterministic reachability regression for turn_server_stateful_fuzz:
// replays the committed seeds in sorted (stable) order and asserts the
// observable-effect counters. The crash-smoke CTest gate only proves the
// target exits cleanly -- a do-nothing target passes it -- so the claimed
// state coverage needs this positive check next to it.
//
// The bootstrap seed is self-contained: one input adds candidates, marks
// both done flags, Starts and drives a timeout, and the target's feedback
// loop answers the check within that same input (libFuzzer shuffles seed
// order, so cross-input ordering must not be load-bearing).
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <vector>

#include "ice_agent_stateful_fuzz.cpp"

namespace {
int run_file(const std::filesystem::path& p) {
    FILE* f = std::fopen(p.c_str(), "rb");
    if (!f) return 1;
    std::vector<std::uint8_t> buf;
    int c;
    while ((c = std::fgetc(f)) != EOF) buf.push_back(static_cast<std::uint8_t>(c));
    std::fclose(f);
    if (!buf.empty()) (void)LLVMFuzzerTestOneInput(buf.data(), buf.size());
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <seeds-dir>\n", argv[0]);
        return 2;
    }
    std::vector<std::filesystem::path> seeds;
    for (const auto& e : std::filesystem::directory_iterator(argv[1])) {
        if (e.is_regular_file()) seeds.push_back(e.path());
    }
    std::sort(seeds.begin(), seeds.end());
    if (seeds.empty()) {
        std::fprintf(stderr, "reachability: no seeds in %s\n", argv[1]);
        return 2;
    }
    for (const auto& s : seeds) {
        if (run_file(s) != 0) return 2;
    }
    int failures = 0;
    auto check = [&](const char* what, unsigned v) {
        if (v == 0) {
            std::fprintf(stderr, "reachability: seeds never reached %s\n", what);
            ++failures;
        }
    };
    check("an answered connectivity check", ev_checks_answered);
    check("Nominated", ev_nominated);
    check("Completed", ev_completed);
    // Note the coupling: after completion, consent checks are the only
    // requests this corpus still answers, so disabling consent starves the
    // 487 assertion too (both fail together -- a dependency, not a false
    // positive; the consent assertion itself fails under consent-off,
    // which is the signal the v0.9.0 false positive lacked).
    check("role-conflict (487) repair processing (role transition + replacement request)",
          ev_role_conflict);
    check("consent requests after completion (RFC 7675, current generation only)", ev_consent);
    if (failures == 0) std::printf("ice seed reachability: OK (%zu seeds)\n", seeds.size());
    return failures == 0 ? 0 : 1;
}
