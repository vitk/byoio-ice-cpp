# Examples / integration demo for the blocking-UDP transport adapter.
# Built only when -DBYOIO_BUILD_EXAMPLES=ON.  The transport header is header-only
# (it lives under include/byoio/transport and is covered by byoio::core's include
# path), so these targets just link the protocol layers + the OpenSSL backend.

add_executable(stun_binding_client stun_binding_client.cpp)
target_link_libraries(stun_binding_client PRIVATE byoio::stun byoio::crypto::openssl)
target_compile_features(stun_binding_client PRIVATE cxx_std_20)

add_executable(stun_server stun_server.cpp)
target_link_libraries(stun_server PRIVATE byoio::stun byoio::crypto::openssl)
target_compile_features(stun_server PRIVATE cxx_std_20)

# Loopback integration test: STUN client <-> server over real loopback UDP.
add_executable(stun_loopback_test stun_loopback_test.cpp)
target_link_libraries(stun_loopback_test PRIVATE byoio::stun byoio::crypto::openssl)
target_compile_features(stun_loopback_test PRIVATE cxx_std_20)
target_link_libraries(stun_loopback_test PRIVATE Threads::Threads)
add_test(NAME stun_loopback_test COMMAND stun_loopback_test)

# Regression test: run_blocking_client must resync its injectable clock
# before arming the initial request, not after (see blocking_udp.hpp).
add_executable(blocking_udp_clock_test blocking_udp_clock_test.cpp)
target_link_libraries(blocking_udp_clock_test PRIVATE byoio::stun byoio::crypto::openssl)
target_compile_features(blocking_udp_clock_test PRIVATE cxx_std_20)
add_test(NAME blocking_udp_clock_test COMMAND blocking_udp_clock_test)

# Checks for the adapter's socket and address helpers: open() replaces the
# socket it holds (and keeps it when it fails), format_address() and
# resolve() behave. Real sockets, hence here and not under tests/.
add_executable(blocking_udp_socket_test blocking_udp_socket_test.cpp)
target_link_libraries(blocking_udp_socket_test PRIVATE byoio::core)
target_compile_features(blocking_udp_socket_test PRIVATE cxx_std_20)
add_test(NAME blocking_udp_socket_test COMMAND blocking_udp_socket_test)

# TURN integration test against a real coturn server (env-configurable via
# BYOIO_COTURN_HOST/PORT/USER/PASS/REALM; skips with exit 77 if coturn is
# not reachable).  Uses the TURN client + blocking-UDP adapter + real OpenSSL.
add_executable(turn_coturn_test turn_coturn_test.cpp)
target_link_libraries(turn_coturn_test PRIVATE byoio::turn byoio::crypto::openssl)
target_compile_features(turn_coturn_test PRIVATE cxx_std_20)
add_test(NAME turn_coturn_test COMMAND turn_coturn_test)
set_tests_properties(turn_coturn_test PROPERTIES SKIP_RETURN_CODE 77)

# TURN echo loopback integration: runs our own TurnServerAgent (with a real relay
# adapter) in a thread and a TurnClient in the main thread over loopback UDP with
# real OpenSSL.  Self-contained — no external coturn required.  Exercises the
# full client+server stack: Allocate/401-reauth, CreatePermission, ChannelBind,
# client->peer->client ChannelData echo, Refresh, Delete.
add_executable(turn_echo turn_echo.cpp)
target_link_libraries(turn_echo PRIVATE byoio::turn byoio::stun byoio::crypto::openssl)
target_compile_features(turn_echo PRIVATE cxx_std_20)
target_link_libraries(turn_echo PRIVATE Threads::Threads)
add_test(NAME turn_echo COMMAND turn_echo)

# ICE echo loopback integration (M11b): two IceAgents each gather a host
# candidate via CandidateGatherer from a real loopback UDP socket, exchange
# candidates/credentials in-process, and converge over real loopback UDP.
# Self-contained — no external STUN/TURN server required.
add_executable(ice_echo ice_echo.cpp)
target_link_libraries(ice_echo PRIVATE byoio::ice byoio::crypto::openssl)
target_compile_features(ice_echo PRIVATE cxx_std_20)
add_test(NAME ice_echo COMMAND ice_echo)

# libnice interop test (M11d): spawns libnice's sdp-example binary as an
# external interop partner, not a build dependency (why: the top-level
# README's "Conformance notes"), and converges with our IceAgent via an
# SDP exchange on the first non-loopback IPv4 address (libnice skips
# loopback when gathering). Skips (ctest exit 77) if libnice's
# sdp-example isn't found; set BYOIO_NICE_AGENT to its path to run it for
# real.
add_executable(ice_nice_interop_test ice_nice_interop_test.cpp)
target_link_libraries(ice_nice_interop_test PRIVATE byoio::ice byoio::crypto::openssl)
target_compile_features(ice_nice_interop_test PRIVATE cxx_std_20)
add_test(NAME ice_nice_interop_test COMMAND ice_nice_interop_test)
set_tests_properties(ice_nice_interop_test PROPERTIES SKIP_RETURN_CODE 77)
