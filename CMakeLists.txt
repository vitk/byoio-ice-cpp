cmake_minimum_required(VERSION 3.22)
project(stunturn_cpp LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---- Options ----
option(STT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(STT_BUILD_TESTS "Build unit tests" ON)
option(STT_BUILD_EXAMPLES "Build blocking-UDP examples + loopback test (M2)" OFF)
option(STT_BUILD_FUZZ "Build fuzz targets (M5, Clang only)" OFF)
option(STT_SANITIZERS "Build with Address+Undefined sanitizers" OFF)
option(STT_COVERAGE "Build with code coverage instrumentation" OFF)
set(STT_CRYPTO "openssl" CACHE STRING "Crypto backend: openssl|none")

# ---- Warning flags ----
if(STT_WARNINGS_AS_ERRORS)
    if(MSVC)
        add_compile_options(/WX /W4)
    else()
        add_compile_options(-Wall -Wextra -Wpedantic -Werror)
    endif()
endif()

# ---- Sanitizers (ASan + UBSan) ----
if(STT_SANITIZERS)
    if(MSVC)
        message(WARNING "STT_SANITIZERS is not supported with MSVC; ignored.")
    else()
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

# ---- Coverage instrumentation (module always included so stt_coverage_track is available) ----
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/coverage.cmake)
if(STT_COVERAGE)
    stt_enable_coverage()
endif()

# ---- stt::core (header-only sans-IO primitives) ----
add_library(stt_core INTERFACE)
add_library(stt::core ALIAS stt_core)
target_include_directories(stt_core INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(stt_core INTERFACE cxx_std_20)
set_target_properties(stt_core PROPERTIES EXPORT_NAME core)

# ---- stt::crypto (header-only: CryptoProvider concept + NullCrypto) ----
add_library(stt_crypto INTERFACE)
add_library(stt::crypto ALIAS stt_crypto)
target_include_directories(stt_crypto INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(stt_crypto INTERFACE stt::core)
target_compile_features(stt_crypto INTERFACE cxx_std_20)
set_target_properties(stt_crypto PROPERTIES EXPORT_NAME crypto)

# ---- stt::stun (header-only: STUN codec + auth, RFC 8489) ----
add_library(stt_stun INTERFACE)
add_library(stt::stun ALIAS stt_stun)
target_include_directories(stt_stun INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(stt_stun INTERFACE stt::core stt::crypto)
target_compile_features(stt_stun INTERFACE cxx_std_20)
set_target_properties(stt_stun PROPERTIES EXPORT_NAME stun)

# ---- stt::turn (header-only: TURN codec, RFC 8656) ----
add_library(stt_turn INTERFACE)
add_library(stt::turn ALIAS stt_turn)
target_include_directories(stt_turn INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(stt_turn INTERFACE stt::stun)
target_compile_features(stt_turn INTERFACE cxx_std_20)
set_target_properties(stt_turn PROPERTIES EXPORT_NAME turn)

# ---- OpenSSL crypto backend ----
if(STT_CRYPTO STREQUAL "openssl")
    find_package(OpenSSL REQUIRED)
    add_library(stt_openssl_crypto src/openssl_crypto.cpp)
    add_library(stt::crypto::openssl ALIAS stt_openssl_crypto)
    target_link_libraries(stt_openssl_crypto
        PUBLIC stt::crypto
        PRIVATE OpenSSL::Crypto)
    target_compile_features(stt_openssl_crypto PUBLIC cxx_std_20)
    set_target_properties(stt_openssl_crypto PROPERTIES EXPORT_NAME crypto::openssl)
endif()

# ---- Tests ----
if(STT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ---- Examples (blocking-UDP transport adapter + loopback integration) ----
if(STT_BUILD_EXAMPLES)
    set(THREADS_PREFER_PTHREADS_LIB ON)
    find_package(Threads REQUIRED)
    enable_testing()
    add_subdirectory(examples)
endif()

# ---- Fuzz targets (libFuzzer, Clang only) ----
if(STT_BUILD_FUZZ)
    enable_testing()
    add_subdirectory(fuzz)
endif()

# ---- Install + pkg-config + CMake package config ----
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
install(TARGETS stt_core stt_crypto stt_stun stt_turn
        EXPORT sttTargets
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(STT_CRYPTO STREQUAL "openssl")
    install(TARGETS stt_openssl_crypto
            EXPORT sttTargets
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(EXPORT sttTargets
        NAMESPACE stt::
        FILE sttTargets.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/stt)
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# Package config so consumers can find_package(stt CONFIG REQUIRED).
configure_package_config_file(cmake/sttConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/sttConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/stt)
write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/sttConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/sttConfig.cmake
              ${CMAKE_CURRENT_BINARY_DIR}/sttConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/stt)

configure_file(cmake/stt.pc.in stt.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/stt.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

# ---- Coverage report target (after all test subdirs registered their targets) ----
if(STT_COVERAGE)
    stt_add_coverage_target()
endif()
