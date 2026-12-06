# libFuzzer targets (M5).  These prove the decoders never crash / OOB on
# arbitrary input, mirroring the RFC's "silently discard" requirement.
#
# libFuzzer's runtime supplies `main`; the targets only define
# LLVMFuzzerTestOneInput.  The runtime is Clang-only (-fsanitize=fuzzer), so we
# gate the targets on Clang.  ASan+UBSan are folded in so trips surface during
# fuzzing; for whole-build instrumentation also set -DBYOIO_SANITIZERS=ON.

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(WARNING
        "BYOIO_BUILD_FUZZ requires Clang's -fsanitize=fuzzer runtime; "
        "skipping fuzz targets (compiler is ${CMAKE_CXX_COMPILER_ID}).")
    return()
endif()

set(BYOIO_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)

# A persistent corpus dir (created on demand) makes fuzz runs reproducible and
# accumulates interesting inputs across invocations.  libFuzzer creates it if
# absent; it is also where `./stun_decode_fuzz corpus/` resumes from.
set(BYOIO_FUZZ_CORPUS_DIR ${CMAKE_CURRENT_BINARY_DIR}/corpus)
file(MAKE_DIRECTORY ${BYOIO_FUZZ_CORPUS_DIR})

function(byoio_add_fuzz name link_lib)
    add_executable(${name} ${name}.cpp)
    target_compile_options(${name} PRIVATE ${BYOIO_FUZZ_FLAGS})
    target_link_options(${name} PRIVATE ${BYOIO_FUZZ_FLAGS})
    target_link_libraries(${name} PRIVATE ${link_lib} byoio::crypto::openssl)
    target_compile_features(${name} PRIVATE cxx_std_20)
    # Run the fuzzer for a few seconds in CI as a regression test.  -max_total_time
    # bounds the run; -max_len keeps inputs small (STUN/TURN messages are tiny).
    # The stateful targets with a committed session (ice_agent_stateful_fuzz
    # and turn_server_stateful_fuzz) also carry seeds (fuzz/seeds/<name>/)
    # that walk one full authenticated session; a target without that
    # directory, stun_client_stateful_fuzz, runs on the writable corpus
    # alone. Without seeds a clean checkout's first run reaches only the
    # unauthenticated paths until coverage feedback rediscovers the dance.
    # The writable corpus dir comes first so new units accumulate there,
    # never in the source tree.
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/seeds/${name})
        set(BYOIO_FUZZ_CORPUS_ARGS ${BYOIO_FUZZ_CORPUS_DIR}
                                   ${CMAKE_CURRENT_SOURCE_DIR}/seeds/${name})
    else()
        set(BYOIO_FUZZ_CORPUS_ARGS ${BYOIO_FUZZ_CORPUS_DIR})
    endif()
    add_test(NAME ${name}
             COMMAND ${name} -max_total_time=2 -max_len=4096 ${BYOIO_FUZZ_CORPUS_ARGS})
endfunction()

byoio_add_fuzz(stun_decode_fuzz byoio::stun)
byoio_add_fuzz(turn_decode_fuzz byoio::turn)
byoio_add_fuzz(channel_data_fuzz byoio::turn)
byoio_add_fuzz(turn_stream_fuzz byoio::turn)
byoio_add_fuzz(stun_client_stateful_fuzz byoio::stun)
byoio_add_fuzz(ice_agent_stateful_fuzz byoio::ice)
byoio_add_fuzz(turn_server_stateful_fuzz byoio::turn)

# Deterministic reachability checks next to the crash-smoke gates: replay
# the committed seeds in sorted order and assert the observable-effect
# counters the fuzz targets maintain. A short libFuzzer run only proves the
# target exits cleanly; these prove the advertised states were entered.
# Built WITHOUT the fuzzer runtime (they provide their own main).
foreach(reach_pair "turn;turn_server_stateful_fuzz" "ice;ice_agent_stateful_fuzz")
    list(GET reach_pair 0 reach_name)
    list(GET reach_pair 1 fuzz_name)
    add_executable(seed_reachability_${reach_name} seed_reachability_${reach_name}.cpp)
    target_compile_options(seed_reachability_${reach_name} PRIVATE -fsanitize=address,undefined
                                                                   -fno-omit-frame-pointer)
    target_link_options(seed_reachability_${reach_name} PRIVATE -fsanitize=address,undefined)
    target_link_libraries(seed_reachability_${reach_name} PRIVATE byoio::crypto::openssl)
    target_compile_features(seed_reachability_${reach_name} PRIVATE cxx_std_20)
    add_test(NAME seed_reachability_${reach_name}
             COMMAND seed_reachability_${reach_name}
                     ${CMAKE_CURRENT_SOURCE_DIR}/seeds/${fuzz_name})
endforeach()
