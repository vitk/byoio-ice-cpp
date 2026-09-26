# cmake/coverage.cmake — code coverage instrumentation + report target.
#
# Enabled with -DSTT_COVERAGE=ON.  Uses Clang source-based coverage
# (-fprofile-instr-generate -fcoverage-mapping) when the compiler is Clang, and
# falls back to GCC gcov (-fprofile-arcs -ftest-coverage) otherwise.
#
# Adds a `stt-coverage` target that runs the registered test executables, merges
# their profiles, and prints a line-level coverage summary (Clang) or a per-file
# gcov summary (GCC).  Test executables register themselves via
# stt_coverage_track(<target>).
include_guard(GLOBAL)

function(stt_enable_coverage)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        set(STT_COVERAGE_FLAGS -fprofile-instr-generate -fcoverage-mapping -O0 -g)
        add_compile_options(${STT_COVERAGE_FLAGS})
        add_link_options(${STT_COVERAGE_FLAGS})
        # Prefer the unversioned binaries on PATH (they match the compiler's
        # LLVM fork and raw-profile format); fall back to system -18 tools.
        find_program(STT_LLVM_PROFDATA llvm-profdata llvm-profdata-18 REQUIRED)
        find_program(STT_LLVM_COV llvm-cov llvm-cov-18 REQUIRED)
        set(STT_COVERAGE_MODE "clang" CACHE INTERNAL "coverage backend")
        set(STT_LLVM_PROFDATA ${STT_LLVM_PROFDATA} CACHE INTERNAL "llvm-profdata path")
        set(STT_LLVM_COV ${STT_LLVM_COV} CACHE INTERNAL "llvm-cov path")
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        set(STT_COVERAGE_FLAGS -fprofile-arcs -ftest-coverage -O0 -g)
        add_compile_options(${STT_COVERAGE_FLAGS})
        add_link_options(${STT_COVERAGE_FLAGS})
        find_program(STT_GCOV gcov REQUIRED)
        set(STT_COVERAGE_MODE "gcc" CACHE INTERNAL "coverage backend")
        set(STT_GCOV ${STT_GCOV} CACHE INTERNAL "gcov path")
    else()
        message(FATAL_ERROR "STT_COVERAGE is not supported for compiler ${CMAKE_CXX_COMPILER_ID}")
    endif()
endfunction()

# Register a test executable for the `stt-coverage` report.
function(stt_coverage_track target)
    set_property(GLOBAL APPEND PROPERTY STT_COVERAGE_TARGETS ${target})
endfunction()

# Build the `stt-coverage` target once, after all test subdirectories have
# registered their targets.
function(stt_add_coverage_target)
    if(NOT STT_COVERAGE_MODE)
        return()  # coverage not enabled; stt_coverage_track calls were harmless no-ops
    endif()
    get_property(targets GLOBAL PROPERTY STT_COVERAGE_TARGETS)
    if(NOT targets)
        message(WARNING "STT_COVERAGE enabled but no test executables registered; skipping stt-coverage target.")
        return()
    endif()
    list(GET targets 0 first_target)

    set(profile_dir ${CMAKE_BINARY_DIR}/coverage-profiles)
    file(MAKE_DIRECTORY ${profile_dir})

    if(STT_COVERAGE_MODE STREQUAL "clang")
        set(merged ${profile_dir}/stt.profdata)
        set(report_dir ${CMAKE_BINARY_DIR}/coverage-report)
        # Build the -object <binary> argument list for llvm-cov (one per tracked
        # test executable, so coverage from every binary's instrumented headers is
        # attributed).
        set(object_args)
        foreach(t ${targets})
            list(APPEND object_args -object $<TARGET_FILE:${t}>)
        endforeach()
        add_custom_target(stt-coverage
            # Run every tracked test executable; each writes its own .profraw.
            COMMAND ${CMAKE_COMMAND} -E env LLVM_PROFILE_FILE=${profile_dir}/stt-%p.profraw
                    ${CMAKE_CTEST_COMMAND} --output-on-failure
            # Merge the raw profiles (shell-expand the glob — CMake custom
            # commands do not glob by default).
            COMMAND ${CMAKE_COMMAND} -E rm -f ${merged}
            COMMAND /bin/sh -c
                    "${STT_LLVM_PROFDATA} merge -o ${merged} ${profile_dir}/stt-*.profraw"
            # Emit a text summary to stdout and an HTML report to disk.
            COMMAND ${STT_LLVM_COV} report -instr-profile=${merged} ${object_args}
                    --ignore-filename-regex=.*/tests/.* --ignore-filename-regex=.*/third_party/.*
            COMMAND ${CMAKE_COMMAND} -E make_directory ${report_dir}
            COMMAND ${STT_LLVM_COV} show -instr-profile=${merged} ${object_args}
                    --format=html --output-dir=${report_dir}
                    --ignore-filename-regex=.*/tests/.* --ignore-filename-regex=.*/third_party/.*
            COMMENT "Generating coverage report (Clang source-based) -> ${report_dir}/index.html"
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    else()  # GCC gcov
        add_custom_target(stt-coverage
            COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
            COMMAND ${STT_GCOV} ${CMAKE_SOURCE_DIR}/src/*.cpp
            COMMENT "Generating coverage summary (GCC gcov) in ${CMAKE_BINARY_DIR}"
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()
endfunction()
