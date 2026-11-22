// Deterministic reachability regression for turn_server_stateful_fuzz:
// replays the committed seeds in sorted (stable) order and asserts the
// observable-effect counters. The crash-smoke CTest gate only proves the
// target exits cleanly -- a do-nothing target passes it -- so the claimed
// state coverage needs this positive check next to it.
//
// Sorted replay matters: the clock-only jump seeds accumulate past the
// allocation lifetime without a timer sweep, leaving the allocation
// expired-but-unswept for the use-time seeds that follow.
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <vector>

#include "turn_server_stateful_fuzz.cpp"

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
    check("AllocateRelaySocket (authenticated allocation)", act_allocate);
    check("SendToPeer (relayed client data)", act_send_to_peer);
    check("AllocationExpired (swept or use-time retirement)", act_allocation_expired);
    check("FreeRelaySocket", act_free_relay);
    check("use-time retirement (expired-but-unswept state entered)", srv_use_time_retirements);
    if (failures == 0) std::printf("turn seed reachability: OK (%zu seeds)\n", seeds.size());
    return failures == 0 ? 0 : 1;
}
