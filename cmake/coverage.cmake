# cmake/coverage.cmake — code coverage instrumentation + report target.
#
# Enabled with -DBYOIO_COVERAGE=ON.  Uses Clang source-based coverage
# (-fprofile-instr-generate -fcoverage-mapping) when the compiler is Clang, and
# falls back to GCC gcov (-fprofile-arcs -ftest-coverage) otherwise.
#
# Adds a `byoio-coverage` target that runs the registered test executables, merges
# their profiles, and prints a line-level coverage summary (Clang) or a per-file
# gcov summary (GCC).  Test executables register themselves via
# byoio_coverage_track(<target>).
include_guard(GLOBAL)

function(byoio_enable_coverage)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        set(BYOIO_COVERAGE_FLAGS -fprofile-instr-generate -fcoverage-mapping -O0 -g)
        add_compile_options(${BYOIO_COVERAGE_FLAGS})
        add_link_options(${BYOIO_COVERAGE_FLAGS})
        # Prefer the unversioned binaries on PATH (they match the compiler's
        # LLVM fork and raw-profile format); fall back to system -18 tools.
        find_program(BYOIO_LLVM_PROFDATA llvm-profdata llvm-profdata-18 REQUIRED)
        find_program(BYOIO_LLVM_COV llvm-cov llvm-cov-18 REQUIRED)
        set(BYOIO_COVERAGE_MODE "clang" CACHE INTERNAL "coverage backend")
        set(BYOIO_LLVM_PROFDATA ${BYOIO_LLVM_PROFDATA} CACHE INTERNAL "llvm-profdata path")
        set(BYOIO_LLVM_COV ${BYOIO_LLVM_COV} CACHE INTERNAL "llvm-cov path")
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        set(BYOIO_COVERAGE_FLAGS -fprofile-arcs -ftest-coverage -O0 -g)
        add_compile_options(${BYOIO_COVERAGE_FLAGS})
        add_link_options(${BYOIO_COVERAGE_FLAGS})
        find_program(BYOIO_GCOV gcov REQUIRED)
        set(BYOIO_COVERAGE_MODE "gcc" CACHE INTERNAL "coverage backend")
        set(BYOIO_GCOV ${BYOIO_GCOV} CACHE INTERNAL "gcov path")
    else()
        message(FATAL_ERROR "BYOIO_COVERAGE is not supported for compiler ${CMAKE_CXX_COMPILER_ID}")
    endif()
endfunction()

# Register a test executable for the `byoio-coverage` report.
function(byoio_coverage_track target)
    set_property(GLOBAL APPEND PROPERTY BYOIO_COVERAGE_TARGETS ${target})
endfunction()

# Build the `byoio-coverage` target once, after all test subdirectories have
# registered their targets.
function(byoio_add_coverage_target)
    if(NOT BYOIO_COVERAGE_MODE)
        return()  # coverage not enabled; byoio_coverage_track calls were harmless no-ops
    endif()
    get_property(targets GLOBAL PROPERTY BYOIO_COVERAGE_TARGETS)
    if(NOT targets)
        message(WARNING "BYOIO_COVERAGE enabled but no test executables registered; skipping byoio-coverage target.")
        return()
    endif()
    list(GET targets 0 first_target)

    set(profile_dir ${CMAKE_BINARY_DIR}/coverage-profiles)
    file(MAKE_DIRECTORY ${profile_dir})

    if(BYOIO_COVERAGE_MODE STREQUAL "clang")
        set(merged ${profile_dir}/byoio.profdata)
        set(report_dir ${CMAKE_BINARY_DIR}/coverage-report)
        # Build the -object <binary> argument list for llvm-cov (one per tracked
        # test executable, so coverage from every binary's instrumented headers is
        # attributed).
        set(object_args)
        foreach(t ${targets})
            list(APPEND object_args -object $<TARGET_FILE:${t}>)
        endforeach()
        add_custom_target(byoio-coverage
            # Run every tracked test executable; each writes its own .profraw.
            COMMAND ${CMAKE_COMMAND} -E env LLVM_PROFILE_FILE=${profile_dir}/byoio-%p.profraw
                    ${CMAKE_CTEST_COMMAND} --output-on-failure
            # Merge the raw profiles (shell-expand the glob — CMake custom
            # commands do not glob by default).
            COMMAND ${CMAKE_COMMAND} -E rm -f ${merged}
            COMMAND /bin/sh -c
                    "${BYOIO_LLVM_PROFDATA} merge -o ${merged} ${profile_dir}/byoio-*.profraw"
            # Emit a text summary to stdout and an HTML report to disk.
            COMMAND ${BYOIO_LLVM_COV} report -instr-profile=${merged} ${object_args}
                    --ignore-filename-regex=.*/tests/.* --ignore-filename-regex=.*/third_party/.*
            COMMAND ${CMAKE_COMMAND} -E make_directory ${report_dir}
            COMMAND ${BYOIO_LLVM_COV} show -instr-profile=${merged} ${object_args}
                    --format=html --output-dir=${report_dir}
                    --ignore-filename-regex=.*/tests/.* --ignore-filename-regex=.*/third_party/.*
            COMMENT "Generating coverage report (Clang source-based) -> ${report_dir}/index.html"
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    else()  # GCC gcov
        add_custom_target(byoio-coverage
            COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
            # The library is header-only, so the instrumented units are the
            # test executables' .gcno files (one per TU, each covering every
            # header it includes), not the single src/*.cpp file.
            COMMAND /bin/sh -c "find ${CMAKE_BINARY_DIR} -name '*.gcno' -exec ${BYOIO_GCOV} {} +"
            COMMENT "Generating coverage summary (GCC gcov) in ${CMAKE_BINARY_DIR}"
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    endif()
endfunction()
