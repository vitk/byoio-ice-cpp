cmake_minimum_required(VERSION 3.22)
project(byoio_ice_cpp LANGUAGES CXX VERSION 0.26.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---- Options ----
option(BYOIO_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
# Defaults ON for this repo's own development builds. Consumers vendoring this
# library via add_subdirectory()/FetchContent should set this OFF, or a plain
# add_subdirectory() also registers all of this library's own test suites in
# the consumer's build (see README.md's "Using this as a dependency").
option(BYOIO_BUILD_TESTS "Build unit tests" ON)
option(BYOIO_BUILD_EXAMPLES "Build blocking-UDP examples + loopback test (M2)" OFF)
option(BYOIO_BUILD_ASIO_TESTS "Build real TCP/TLS Boost.Asio and coturn integration tests" OFF)
option(BYOIO_BUILD_ASIO_EXAMPLES "Build asynchronous Boost.Asio UDP examples" OFF)
option(BYOIO_BUILD_NETNS_TESTS "Enable Linux namespace NAT tests using async examples" OFF)
option(BYOIO_BUILD_INTERLEAVE_TESTS "Build the TURN client's interleaving test (one slow case; CI leaves it off)" OFF)
option(BYOIO_BUILD_FUZZ "Build fuzz targets (M5, Clang only)" OFF)
option(BYOIO_SANITIZERS "Build with Address+Undefined sanitizers" OFF)
option(BYOIO_COVERAGE "Build with code coverage instrumentation" OFF)
set(BYOIO_CRYPTO "openssl" CACHE STRING "Crypto backend: openssl|none")
set_property(CACHE BYOIO_CRYPTO PROPERTY STRINGS openssl none)
if(NOT BYOIO_CRYPTO STREQUAL "openssl" AND NOT BYOIO_CRYPTO STREQUAL "none")
    message(FATAL_ERROR "BYOIO_CRYPTO must be 'openssl' or 'none' (got '${BYOIO_CRYPTO}')")
endif()
# Every test target in tests/CMakeLists.txt links byoio::crypto::openssl
# directly (it only exists when BYOIO_CRYPTO=openssl), so BYOIO_BUILD_TESTS=ON
# (the default) with any other backend fails configure deep inside that
# subdirectory with a cryptic "target not found" error. Catch it here instead,
# with an actionable message, rather than splitting every test target into
# backend-conditional variants.
if(BYOIO_BUILD_TESTS AND NOT BYOIO_CRYPTO STREQUAL "openssl")
    message(FATAL_ERROR
        "BYOIO_BUILD_TESTS=ON requires BYOIO_CRYPTO=openssl (every test target links "
        "byoio::crypto::openssl). Configure with -DBYOIO_BUILD_TESTS=OFF to build with "
        "BYOIO_CRYPTO=${BYOIO_CRYPTO} -- see README.md's \"Using this as a dependency\".")
endif()

if(BYOIO_BUILD_ASIO_TESTS AND NOT BYOIO_BUILD_TESTS)
    message(FATAL_ERROR "BYOIO_BUILD_ASIO_TESTS requires BYOIO_BUILD_TESTS=ON")
endif()
if(BYOIO_BUILD_NETNS_TESTS AND NOT BYOIO_BUILD_ASIO_EXAMPLES)
    message(FATAL_ERROR "BYOIO_BUILD_NETNS_TESTS requires BYOIO_BUILD_ASIO_EXAMPLES=ON")
endif()
if(BYOIO_BUILD_INTERLEAVE_TESTS AND NOT BYOIO_BUILD_TESTS)
    message(FATAL_ERROR "BYOIO_BUILD_INTERLEAVE_TESTS requires BYOIO_BUILD_TESTS=ON")
endif()

# ---- Windows/MSVC portability ----
# These apply to everything built from this tree (library targets are
# header-only; the TUs are tests/examples/fuzz). NOMINMAX/WIN32_LEAN_AND_MEAN
# keep windows.h -- dragged in by OpenSSL's headers -- from defining min()/max
# macros that break std::min/std::max uses in the library headers. Consumers
# compiling the headers on Windows need NOMINMAX defined on their side too.
# OPENSSL_SUPPRESS_DEPRECATED: the minimum supported OpenSSL is 3.0, but 4.x
# (e.g. chocolatey on CI) deprecates still-supported APIs like SSL_set1_host.
# /bigobj: a translation unit that instantiates these headers as heavily as
# the tests do, doctest included, holds more sections than an object file may
# by default. MSVC 19.52 stopped with C1128 on tests/ice_nat_sim_tests.cpp
# once the ICE agent learned to wait for the updated candidate exchange. A
# consumer's translation unit that instantiates as much needs /bigobj on its
# side too.
if(MSVC)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN OPENSSL_SUPPRESS_DEPRECATED)
    add_compile_options(/bigobj)
endif()

# ---- Warning flags ----
if(BYOIO_WARNINGS_AS_ERRORS)
    if(MSVC)
        # /wd4459 (declaration hides global): the Linux flags do not enable
        # -Wshadow either, and test fixtures (client/server/peer/relayed, in
        # tests/*_support.hpp) collide with same-named parameters in headers.
        add_compile_options(/WX /W4 /wd4459)
    else()
        add_compile_options(-Wall -Wextra -Wpedantic -Werror)
    endif()
endif()

# ---- Sanitizers (ASan + UBSan) ----
if(BYOIO_SANITIZERS)
    if(MSVC)
        message(WARNING "BYOIO_SANITIZERS is not supported with MSVC; ignored.")
    else()
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

# ---- Coverage instrumentation (module always included so byoio_coverage_track is available) ----
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/coverage.cmake)
if(BYOIO_COVERAGE)
    byoio_enable_coverage()
endif()

# ---- byoio::core (header-only sans-IO primitives) ----
add_library(byoio_core INTERFACE)
add_library(byoio::core ALIAS byoio_core)
target_include_directories(byoio_core INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(byoio_core INTERFACE cxx_std_20)
set_target_properties(byoio_core PROPERTIES EXPORT_NAME core)

# ---- byoio::crypto (header-only: CryptoProvider concept + NullCrypto) ----
add_library(byoio_crypto INTERFACE)
add_library(byoio::crypto ALIAS byoio_crypto)
target_include_directories(byoio_crypto INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(byoio_crypto INTERFACE byoio::core)
target_compile_features(byoio_crypto INTERFACE cxx_std_20)
set_target_properties(byoio_crypto PROPERTIES EXPORT_NAME crypto)

# ---- byoio::stun (header-only: STUN codec + auth, RFC 8489) ----
add_library(byoio_stun INTERFACE)
add_library(byoio::stun ALIAS byoio_stun)
target_include_directories(byoio_stun INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(byoio_stun INTERFACE byoio::core byoio::crypto)
target_compile_features(byoio_stun INTERFACE cxx_std_20)
set_target_properties(byoio_stun PROPERTIES EXPORT_NAME stun)

# ---- byoio::turn (header-only: TURN codec, RFC 8656) ----
add_library(byoio_turn INTERFACE)
add_library(byoio::turn ALIAS byoio_turn)
target_include_directories(byoio_turn INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(byoio_turn INTERFACE byoio::stun)
target_compile_features(byoio_turn INTERFACE cxx_std_20)
set_target_properties(byoio_turn PROPERTIES EXPORT_NAME turn)

# ---- byoio::ice (header-only: ICE candidate model + connectivity checks +
#      candidate gathering, RFC 8445) ----
# M7 added stun (connectivity-check messages reuse the STUN Binding codec +
# integrity/auth); M11b adds turn (CandidateGatherer allocates relay
# candidates via TurnClient).
add_library(byoio_ice INTERFACE)
add_library(byoio::ice ALIAS byoio_ice)
target_include_directories(byoio_ice INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(byoio_ice INTERFACE byoio::core byoio::stun byoio::turn)
target_compile_features(byoio_ice INTERFACE cxx_std_20)
set_target_properties(byoio_ice PROPERTIES EXPORT_NAME ice)

# ---- byoio::netsim (header-only: simulated-network NAT-traversal test harness,
#      M12) ----
# An adapter-layer library symmetrical to byoio::transport (see that target's
# comment below): links only byoio::core (TransportAddress/Bytes), never
# byoio::stun/turn/ice, so it stays protocol-agnostic plumbing that just moves
# opaque byte payloads between simulated endpoints. Unlike byoio::transport it
# needs no real socket headers or threads, so it is not gated behind
# BYOIO_BUILD_EXAMPLES -- it's available whenever BYOIO_BUILD_TESTS is on,
# since tests are where it's actually used.
add_library(byoio_netsim INTERFACE)
add_library(byoio::netsim ALIAS byoio_netsim)
target_include_directories(byoio_netsim INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(byoio_netsim INTERFACE byoio::core)
target_compile_features(byoio_netsim INTERFACE cxx_std_20)
set_target_properties(byoio_netsim PROPERTIES EXPORT_NAME netsim)

# ---- OpenSSL crypto backend ----
if(BYOIO_CRYPTO STREQUAL "openssl")
    find_package(OpenSSL 3.0 REQUIRED)
    add_library(byoio_tls INTERFACE)
    add_library(byoio::transport::tls ALIAS byoio_tls)
    target_link_libraries(byoio_tls INTERFACE byoio::core OpenSSL::SSL)
    set_target_properties(byoio_tls PROPERTIES EXPORT_NAME transport::tls)
    add_library(byoio_openssl_crypto src/openssl_crypto.cpp)
    add_library(byoio::crypto::openssl ALIAS byoio_openssl_crypto)
    target_link_libraries(byoio_openssl_crypto
        PUBLIC byoio::crypto
        PRIVATE OpenSSL::Crypto)
    target_compile_features(byoio_openssl_crypto PUBLIC cxx_std_20)
    set_target_properties(byoio_openssl_crypto PROPERTIES EXPORT_NAME crypto::openssl)
endif()

# ---- Tests ----
if(BYOIO_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ---- Examples (blocking-UDP transport adapter + loopback integration) ----
if(BYOIO_BUILD_EXAMPLES)
    set(THREADS_PREFER_PTHREADS_LIB ON)
    find_package(Threads REQUIRED)
    enable_testing()
    add_subdirectory(examples)
endif()

# ---- Optional asynchronous UDP examples (independent of POSIX examples) ----
if(BYOIO_BUILD_ASIO_EXAMPLES)
    if(NOT BYOIO_CRYPTO STREQUAL "openssl")
        message(FATAL_ERROR "BYOIO_BUILD_ASIO_EXAMPLES requires BYOIO_CRYPTO=openssl")
    endif()
    enable_testing()
    add_subdirectory(examples/asio)
endif()

# ---- Fuzz targets (libFuzzer, Clang only) ----
if(BYOIO_BUILD_FUZZ)
    enable_testing()
    add_subdirectory(fuzz)
endif()

# ---- Install + pkg-config + CMake package config ----
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
install(TARGETS byoio_core byoio_crypto byoio_stun byoio_turn byoio_ice byoio_netsim
        EXPORT byoioTargets
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(BYOIO_CRYPTO STREQUAL "openssl")
    install(TARGETS byoio_openssl_crypto byoio_tls
            EXPORT byoioTargets
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(EXPORT byoioTargets
        NAMESPACE byoio::
        FILE byoioTargets.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/byoio)
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# Package config so consumers can find_package(byoio CONFIG REQUIRED).
configure_package_config_file(cmake/byoioConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/byoioConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/byoio)
write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/byoioConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        # README.md's "Using this as a dependency" promises breaking changes
        # between minor versions while the project is 0.x, so minor versions
        # are the compatibility boundary until 1.0.
        COMPATIBILITY SameMinorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/byoioConfig.cmake
              ${CMAKE_CURRENT_BINARY_DIR}/byoioConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/byoio)

# Backend-conditional Libs/Requires.private: a `none`-backend build never
# builds byoio::crypto::openssl, so the .pc must not claim it either (a
# codec-only consumer linking against it would otherwise fail with
# "cannot find -lbyoio_openssl_crypto"). byoio_openssl_crypto is a *static*
# archive with unresolved libcrypto symbols, so -lcrypto is a mandatory,
# unconditional link requirement of using it -- not merely a transitive
# dependency that only matters for a fully-static consumer build. Putting it
# only in Requires.private (as a prior version of this file did) silently
# breaks the documented plain `pkg-config --cflags --libs byoio` command,
# since pkg-config only expands Requires.private under `--static`. Emit
# -lcrypto directly in the public Libs: line instead; Requires.private is
# kept so a full `--static` chain still picks up OpenSSL's own transitive
# deps (e.g. -ldl -pthread) via its own .pc file.
if(BYOIO_CRYPTO STREQUAL "openssl")
    set(BYOIO_PC_LIBS_EXTRA " -lbyoio_openssl_crypto -lcrypto")
    set(BYOIO_PC_REQUIRES_PRIVATE_LINE "Requires.private: openssl")
else()
    set(BYOIO_PC_LIBS_EXTRA "")
    set(BYOIO_PC_REQUIRES_PRIVATE_LINE "")
endif()
# Relocatable prefix: compute the installed .pc's directory's path back up to
# the install prefix, so `prefix=${pcfiledir}/<relative>` resolves correctly
# via pkg-config's own pcfiledir variable even if the tree is installed with
# `cmake --install --prefix <other>` (overriding the configure-time prefix)
# or moved after install, rather than baking in a configure-time-only absolute
# path.
file(RELATIVE_PATH BYOIO_PC_PREFIX_RELATIVE
     "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig"
     "${CMAKE_INSTALL_PREFIX}")
configure_file(cmake/byoio.pc.in byoio.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/byoio.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

# ---- Coverage report target (after all test subdirs registered their targets) ----
if(BYOIO_COVERAGE)
    byoio_add_coverage_target()
endif()
