# libFuzzer targets (M5).  These prove the decoders never crash / OOB on
# arbitrary input, mirroring the RFC's "silently discard" requirement.
#
# libFuzzer's runtime supplies `main`; the targets only define
# LLVMFuzzerTestOneInput.  The runtime is Clang-only (-fsanitize=fuzzer), so we
# gate the targets on Clang.  ASan+UBSan are folded in so trips surface during
# fuzzing; for whole-build instrumentation also set -DSTT_SANITIZERS=ON.

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(WARNING
        "STT_BUILD_FUZZ requires Clang's -fsanitize=fuzzer runtime; "
        "skipping fuzz targets (compiler is ${CMAKE_CXX_COMPILER_ID}).")
    return()
endif()

set(STT_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)

# A persistent corpus dir (created on demand) makes fuzz runs reproducible and
# accumulates interesting inputs across invocations.  libFuzzer creates it if
# absent; it is also where `./stun_decode_fuzz corpus/` resumes from.
set(STT_FUZZ_CORPUS_DIR ${CMAKE_CURRENT_BINARY_DIR}/corpus)
file(MAKE_DIRECTORY ${STT_FUZZ_CORPUS_DIR})

function(stt_add_fuzz name link_lib)
    add_executable(${name} ${name}.cpp)
    target_compile_options(${name} PRIVATE ${STT_FUZZ_FLAGS})
    target_link_options(${name} PRIVATE ${STT_FUZZ_FLAGS})
    target_link_libraries(${name} PRIVATE ${link_lib} stt::crypto::openssl)
    target_compile_features(${name} PRIVATE cxx_std_20)
    # Run the fuzzer for a few seconds in CI as a regression test.  -max_total_time
    # bounds the run; -max_len keeps inputs small (STUN/TURN messages are tiny).
    add_test(NAME ${name} COMMAND ${name} -max_total_time=2 -max_len=4096
                                    ${STT_FUZZ_CORPUS_DIR})
endfunction()

stt_add_fuzz(stun_decode_fuzz stt::stun)
stt_add_fuzz(turn_decode_fuzz stt::turn)
stt_add_fuzz(channel_data_fuzz stt::turn)
