# Vendored single-header doctest, treated as a system include so its (rare)
# warnings are suppressed under -Werror.
add_library(byoio_doctest INTERFACE)
target_include_directories(byoio_doctest SYSTEM INTERFACE
    ${CMAKE_SOURCE_DIR}/third_party/doctest)

add_executable(byoio_core_tests core_tests.cpp)
target_link_libraries(byoio_core_tests PRIVATE byoio::core byoio_doctest)
target_compile_features(byoio_core_tests PRIVATE cxx_std_20)
add_test(NAME byoio_core_tests COMMAND byoio_core_tests)
byoio_coverage_track(byoio_core_tests)

add_executable(byoio_crypto_tests crypto_tests.cpp)
target_link_libraries(byoio_crypto_tests PRIVATE byoio::crypto byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_crypto_tests PRIVATE cxx_std_20)
add_test(NAME byoio_crypto_tests COMMAND byoio_crypto_tests)
byoio_coverage_track(byoio_crypto_tests)

add_executable(byoio_stun_tests stun_tests.cpp)
target_link_libraries(byoio_stun_tests PRIVATE byoio::stun byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_stun_tests PRIVATE cxx_std_20)
add_test(NAME byoio_stun_tests COMMAND byoio_stun_tests)
byoio_coverage_track(byoio_stun_tests)

add_executable(byoio_turn_tests turn_tests.cpp)
target_link_libraries(byoio_turn_tests PRIVATE byoio::turn byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_turn_tests PRIVATE cxx_std_20)
add_test(NAME byoio_turn_tests COMMAND byoio_turn_tests)
byoio_coverage_track(byoio_turn_tests)

# Several translation units, one executable, with the fixtures they share in
# turn_client_support.hpp. The units are listed in the order their cases had in
# the single file they were split from; turn_client_even_port_tests.cpp,
# turn_client_allocate_success_tests.cpp and turn_client_inbound_tests.cpp
# were never in it and come last, in that order. Doctest itself takes no
# notice: it runs the cases file by file in alphabetical order
# (--order-by=file, its default).
add_executable(byoio_turn_client_tests
    turn_client_tests.cpp turn_client_delete_tests.cpp turn_client_relay_tests.cpp
    turn_client_auth_tests.cpp turn_client_lifecycle_tests.cpp
    turn_client_names.cpp turn_client_even_port_tests.cpp
    turn_client_allocate_success_tests.cpp turn_client_inbound_tests.cpp)
target_link_libraries(byoio_turn_client_tests PRIVATE byoio::turn byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_turn_client_tests PRIVATE cxx_std_20)
add_test(NAME byoio_turn_client_tests COMMAND byoio_turn_client_tests)
byoio_coverage_track(byoio_turn_client_tests)

# Every sequence of answers, ticks and a failed connection on a client with a
# Refresh, a CreatePermission, a ChannelBind and a Delete in flight together,
# on a datagram transport and on a reliable one, held against invariants
# (turn_client_interleave_tests.cpp): one case, as long as its depth -- about
# twenty-two seconds in a Debug build, about eighty-three seconds under the
# sanitizers. So
# it is opt-in, BYOIO_BUILD_INTERLEAVE_TESTS, and CI leaves it off. Its own
# suite, and on its own clock: four events where NDEBUG is defined, three in a
# Debug build, where the fourth takes minutes unoptimized.
# tools/turn_interleave_control.py breaks the client one way per invariant and
# requires this suite to fail on each; it is run by hand.
if(BYOIO_BUILD_INTERLEAVE_TESTS)
    add_executable(byoio_turn_client_interleave_tests turn_client_interleave_tests.cpp)
    target_link_libraries(byoio_turn_client_interleave_tests PRIVATE byoio::turn byoio::crypto::openssl byoio_doctest)
    target_compile_features(byoio_turn_client_interleave_tests PRIVATE cxx_std_20)
    add_test(NAME byoio_turn_client_interleave_tests COMMAND byoio_turn_client_interleave_tests)
    set_tests_properties(byoio_turn_client_interleave_tests PROPERTIES TIMEOUT 300)
    byoio_coverage_track(byoio_turn_client_interleave_tests)
endif()

add_executable(byoio_stun_client_tests stun_client_tests.cpp)
target_link_libraries(byoio_stun_client_tests PRIVATE byoio::stun byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_stun_client_tests PRIVATE cxx_std_20)
add_test(NAME byoio_stun_client_tests COMMAND byoio_stun_client_tests)
byoio_coverage_track(byoio_stun_client_tests)

add_executable(byoio_stun_server_tests stun_server_tests.cpp)
target_link_libraries(byoio_stun_server_tests PRIVATE byoio::stun byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_stun_server_tests PRIVATE cxx_std_20)
add_test(NAME byoio_stun_server_tests COMMAND byoio_stun_server_tests)
byoio_coverage_track(byoio_stun_server_tests)

# Password-algorithm negotiation (RFC 8489 §9.2): the shared helpers, the
# server nonce, and a STUN client against a STUN server, all on real HMACs.
add_executable(byoio_stun_auth_tests stun_auth_tests.cpp)
target_link_libraries(byoio_stun_auth_tests PRIVATE byoio::stun byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_stun_auth_tests PRIVATE cxx_std_20)
add_test(NAME byoio_stun_auth_tests COMMAND byoio_stun_auth_tests)
byoio_coverage_track(byoio_stun_auth_tests)

# Several translation units in the original case order (see
# byoio_turn_client_tests above); fixtures in turn_server_support.hpp.
add_executable(byoio_turn_server_tests
    turn_server_tests.cpp turn_server_refresh_tests.cpp turn_server_auth_tests.cpp
    turn_server_validation_tests.cpp turn_server_expiry_tests.cpp
    turn_server_even_port_tests.cpp turn_server_names.cpp)
target_link_libraries(byoio_turn_server_tests PRIVATE byoio::turn byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_turn_server_tests PRIVATE cxx_std_20)
add_test(NAME byoio_turn_server_tests COMMAND byoio_turn_server_tests)
byoio_coverage_track(byoio_turn_server_tests)

add_executable(byoio_stun_uri_tests stun_uri_tests.cpp)
target_link_libraries(byoio_stun_uri_tests PRIVATE byoio::stun byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_stun_uri_tests PRIVATE cxx_std_20)
add_test(NAME byoio_stun_uri_tests COMMAND byoio_stun_uri_tests)
byoio_coverage_track(byoio_stun_uri_tests)

# M6: ICE candidate model (RFC 8445 §5.1/§6.1.2) — pure data/arithmetic, no
# STUN/TURN dependency yet.
add_executable(byoio_ice_candidate_tests ice_candidate_tests.cpp)
target_link_libraries(byoio_ice_candidate_tests PRIVATE byoio::ice byoio_doctest)
target_compile_features(byoio_ice_candidate_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_candidate_tests COMMAND byoio_ice_candidate_tests)
byoio_coverage_track(byoio_ice_candidate_tests)

# M7: ICE STUN attributes + connectivity-check message building/parsing +
# role-conflict resolution (RFC 8445 §7).
add_executable(byoio_ice_check_tests ice_check_tests.cpp)
target_link_libraries(byoio_ice_check_tests PRIVATE byoio::ice byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_ice_check_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_check_tests COMMAND byoio_ice_check_tests)
byoio_coverage_track(byoio_ice_check_tests)

# M7: stateful per-pair connectivity check transaction (RFC 8445 §7.2) with
# retransmission, built on top of the message layer above.
add_executable(byoio_ice_check_transaction_tests ice_check_transaction_tests.cpp)
target_link_libraries(byoio_ice_check_transaction_tests PRIVATE byoio::ice byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_ice_check_transaction_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_check_transaction_tests COMMAND byoio_ice_check_transaction_tests)
byoio_coverage_track(byoio_ice_check_transaction_tests)

# M8: Checklist scheduler -- RFC 8445 §6.1.4 frozen algorithm + §7.2.5.4
# triggered-check queue. Pure data-structure milestone, no networking.
add_executable(byoio_ice_checklist_scheduler_tests ice_checklist_scheduler_tests.cpp)
target_link_libraries(byoio_ice_checklist_scheduler_tests PRIVATE byoio::ice byoio_doctest)
target_compile_features(byoio_ice_checklist_scheduler_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_checklist_scheduler_tests COMMAND byoio_ice_checklist_scheduler_tests)
byoio_coverage_track(byoio_ice_checklist_scheduler_tests)

# M8: IceAgent orchestration -- Ta pacing, per-pair check transactions,
# inbound check handling, peer-reflexive learning, role conflict, nomination.
add_executable(byoio_ice_relay_bridge_tests ice_relay_bridge_tests.cpp)
target_link_libraries(byoio_ice_relay_bridge_tests PRIVATE
    byoio::ice byoio::turn byoio::crypto::openssl byoio_doctest)
byoio_coverage_track(byoio_ice_relay_bridge_tests)
add_test(NAME byoio_ice_relay_bridge_tests COMMAND byoio_ice_relay_bridge_tests)

# Several translation units in the original case order (see
# byoio_turn_client_tests above); fixtures in ice_agent_support.hpp. The
# last is both-lite with several pairs (RFC 8445 §8.2).
add_executable(byoio_ice_agent_tests
    ice_agent_tests.cpp ice_agent_check_tests.cpp ice_agent_nomination_tests.cpp
    ice_agent_lite_tests.cpp ice_agent_both_lite_tests.cpp)
target_link_libraries(byoio_ice_agent_tests PRIVATE byoio::ice byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_ice_agent_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_agent_tests COMMAND byoio_ice_agent_tests)
byoio_coverage_track(byoio_ice_agent_tests)

# M9a: SDP candidate-attribute string parse/format (RFC 8839 §5.1). Pure
# string<->Candidate conversion, no networking.
add_executable(byoio_ice_sdp_candidate_tests ice_sdp_candidate_tests.cpp)
target_link_libraries(byoio_ice_sdp_candidate_tests PRIVATE byoio::ice byoio_doctest)
target_compile_features(byoio_ice_sdp_candidate_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_sdp_candidate_tests COMMAND byoio_ice_sdp_candidate_tests)
byoio_coverage_track(byoio_ice_sdp_candidate_tests)

# M11a/M11b/M11c: candidate gathering -- host candidates from an adapter-supplied
# interface list (RFC 8445 §5.1.1), server-reflexive (StunClientTransaction) and
# relay (TurnClient) candidates from configured STUN/TURN servers, and mDNS
# name assignment for host candidates (mDNS candidates draft).
add_executable(byoio_ice_gather_tests ice_gather_tests.cpp)
target_link_libraries(byoio_ice_gather_tests PRIVATE byoio::ice byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_ice_gather_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_gather_tests COMMAND byoio_ice_gather_tests)
byoio_coverage_track(byoio_ice_gather_tests)

# M11c: mDNS name generation/helpers (mDNS candidates draft §3.1.1). Pure, no
# networking (the MdnsRegistrar/MdnsResolver adapter concepts are exercised
# indirectly via CandidateGatherer's mdns opt-in above).
add_executable(byoio_ice_mdns_tests ice_mdns_tests.cpp)
target_link_libraries(byoio_ice_mdns_tests PRIVATE byoio::ice byoio::crypto::openssl
                                                 byoio_doctest)
target_compile_features(byoio_ice_mdns_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_mdns_tests COMMAND byoio_ice_mdns_tests)
byoio_coverage_track(byoio_ice_mdns_tests)

# M12a: byoio::netsim fabric -- segments, address pools, endpoints, virtual
# clock, link impairment, multi-segment routing (no NAT translation yet; that
# lands in M12b). No crypto/protocol dependency, only byoio::core.
add_executable(byoio_netsim_network_tests netsim_network_tests.cpp)
target_link_libraries(byoio_netsim_network_tests PRIVATE byoio::netsim byoio_doctest)
target_compile_features(byoio_netsim_network_tests PRIVATE cxx_std_20)
add_test(NAME byoio_netsim_network_tests COMMAND byoio_netsim_network_tests)
byoio_coverage_track(byoio_netsim_network_tests)

# M12b: NatBox -- RFC 4787 mapping/filtering/port-assignment/mapping-refresh/
# hairpinning semantics, exercised directly and wired into SimNetwork's
# routing (presets, the precise symmetric-vs-symmetric mechanism,
# hairpinning on/off, double-NAT/NAT444 chains).
add_executable(byoio_netsim_nat_tests netsim_nat_tests.cpp)
target_link_libraries(byoio_netsim_nat_tests PRIVATE byoio::netsim byoio_doctest)
target_compile_features(byoio_netsim_nat_tests PRIVATE cxx_std_20)
add_test(NAME byoio_netsim_nat_tests COMMAND byoio_netsim_nat_tests)
byoio_coverage_track(byoio_netsim_nat_tests)

# M12c: real StunClientTransaction + StunServerAgent driven over
# SimNetwork/SimSocket through various NAT configs -- confirms gathered
# server-reflexive addresses are genuinely usable (match the NAT's live
# mapping) and that a NAT'd server with no forwarded mapping is unreachable.
add_executable(byoio_netsim_stun_tests netsim_stun_tests.cpp)
target_link_libraries(byoio_netsim_stun_tests PRIVATE byoio::stun byoio::netsim byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_netsim_stun_tests PRIVATE cxx_std_20)
add_test(NAME byoio_netsim_stun_tests COMMAND byoio_netsim_stun_tests)
byoio_coverage_track(byoio_netsim_stun_tests)

# M12c: real TurnClient + TurnServerAgent (with a SimSocket-based relay
# adapter) driven over SimNetwork -- proves a relay candidate bypasses the
# client's own NAT mapping/filtering entirely, including the Symmetric-NAT
# case netsim_nat_tests.cpp already showed defeats unassisted peer-to-peer
# connectivity.
add_executable(byoio_netsim_turn_tests netsim_turn_tests.cpp)
target_link_libraries(byoio_netsim_turn_tests PRIVATE byoio::turn byoio::stun byoio::netsim byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_netsim_turn_tests PRIVATE cxx_std_20)
add_test(NAME byoio_netsim_turn_tests COMMAND byoio_netsim_turn_tests)
byoio_coverage_track(byoio_netsim_turn_tests)

# M12d: the full ICE NAT-traversal scenario matrix -- CandidateGatherer +
# IceAgent, unmodified, driven over SimNetwork across the RFC 8445 scenario
# matrix (no-NAT control, Full/Restricted/Port-Restricted Cone, the
# symmetric-vs-symmetric MUST-fail case and its TURN-rescued MUST-succeed
# counterpart, same-LAN/hairpinning, double-NAT/NAT444, consent freshness vs
# binding timeout, port-assignment robustness, and a lossy/latent path).
add_executable(byoio_ice_nat_sim_tests ice_nat_sim_tests.cpp)
target_link_libraries(byoio_ice_nat_sim_tests PRIVATE byoio::ice byoio::turn byoio::stun byoio::netsim byoio::crypto::openssl byoio_doctest)
target_compile_features(byoio_ice_nat_sim_tests PRIVATE cxx_std_20)
add_test(NAME byoio_ice_nat_sim_tests COMMAND byoio_ice_nat_sim_tests)
byoio_coverage_track(byoio_ice_nat_sim_tests)

add_executable(byoio_netsim_stream_tests netsim_stream_tests.cpp)
target_link_libraries(byoio_netsim_stream_tests PRIVATE byoio::netsim byoio::turn byoio::crypto::openssl byoio_doctest)
add_test(NAME byoio_netsim_stream_tests COMMAND byoio_netsim_stream_tests)
byoio_coverage_track(byoio_netsim_stream_tests)
add_executable(byoio_netsim_turn_stream_tests netsim_turn_stream_tests.cpp)
target_link_libraries(byoio_netsim_turn_stream_tests PRIVATE byoio::netsim byoio::turn byoio::crypto::openssl byoio::transport::tls byoio_doctest)
add_test(NAME byoio_netsim_turn_stream_tests COMMAND byoio_netsim_turn_stream_tests)
byoio_coverage_track(byoio_netsim_turn_stream_tests)

# The two programs of the coturn interoperability driver (run_coturn_auth.py):
# this library's clients and its two servers under long-term credentials, on
# loopback UDP through the blocking adapter, each writing every datagram as
# hex for the driver to read. They need neither coturn nor Python to build,
# and clang-tidy lints what it finds under tests/, so they are built wherever
# tests are -- but not with MSVC, which has no POSIX socket headers. The test
# is registered with the other coturn interop tests below.
if(NOT WIN32)
    find_package(Threads REQUIRED)
    foreach(program client server)
        add_executable(byoio_interop_auth_${program} interop_auth/auth_${program}.cpp)
        target_link_libraries(byoio_interop_auth_${program} PRIVATE
            byoio::stun byoio::turn byoio::crypto::openssl Threads::Threads)
        target_compile_features(byoio_interop_auth_${program} PRIVATE cxx_std_20)
    endforeach()
endif()

if(BYOIO_BUILD_ASIO_TESTS)
    find_package(Boost CONFIG REQUIRED)
    find_package(Threads REQUIRED)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_executable(byoio_asio_turn_stream_tests asio_turn_stream_tests.cpp)
    target_link_libraries(byoio_asio_turn_stream_tests PRIVATE
        byoio::turn byoio::crypto::openssl byoio::transport::tls
        Boost::headers Threads::Threads byoio_doctest)
    add_test(NAME byoio_asio_turn_stream_tests COMMAND byoio_asio_turn_stream_tests)
    set_tests_properties(byoio_asio_turn_stream_tests PROPERTIES TIMEOUT 60)
    byoio_coverage_track(byoio_asio_turn_stream_tests)
    foreach(mode tcp tls)
        add_test(NAME byoio_coturn_${mode}_interop COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/run_coturn_stream.py
            $<TARGET_FILE:byoio_asio_turn_stream_tests> ${mode})
        set_tests_properties(byoio_coturn_${mode}_interop PROPERTIES
            SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
    if(NOT WIN32)
        add_test(NAME byoio_coturn_auth_interop COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/run_coturn_auth.py
            $<TARGET_FILE:byoio_interop_auth_client> $<TARGET_FILE:byoio_interop_auth_server>)
        set_tests_properties(byoio_coturn_auth_interop PROPERTIES
            SKIP_RETURN_CODE 77 TIMEOUT 180)
    endif()
endif()
