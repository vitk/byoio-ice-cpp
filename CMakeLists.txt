cmake_minimum_required(VERSION 3.22)
project(stunturn_cpp LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---- Options ----
option(STT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(STT_BUILD_TESTS "Build unit tests" ON)
option(STT_BUILD_TRANSPORT "Build transport adapters (M2+)" OFF)
option(STT_BUILD_EXAMPLES "Build blocking-UDP examples + loopback test (M2)" OFF)
option(STT_BUILD_FUZZ "Build fuzz targets (M5)" OFF)
set(STT_CRYPTO "openssl" CACHE STRING "Crypto backend: openssl|none")

# ---- Warning flags ----
if(STT_WARNINGS_AS_ERRORS)
    if(MSVC)
        add_compile_options(/WX /W4)
    else()
        add_compile_options(-Wall -Wextra -Wpedantic -Werror)
    endif()
endif()

# ---- stt::core (header-only sans-IO primitives) ----
add_library(stt_core INTERFACE)
add_library(stt::core ALIAS stt_core)
target_include_directories(stt_core INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(stt_core INTERFACE cxx_std_20)

# ---- stt::crypto (header-only: CryptoProvider concept + NullCrypto) ----
add_library(stt_crypto INTERFACE)
add_library(stt::crypto ALIAS stt_crypto)
target_include_directories(stt_crypto INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(stt_crypto INTERFACE stt::core)
target_compile_features(stt_crypto INTERFACE cxx_std_20)

# ---- stt::stun (header-only: STUN codec + auth, RFC 8489) ----
add_library(stt_stun INTERFACE)
add_library(stt::stun ALIAS stt_stun)
target_include_directories(stt_stun INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(stt_stun INTERFACE stt::core stt::crypto)
target_compile_features(stt_stun INTERFACE cxx_std_20)

# ---- stt::turn (header-only: TURN codec, RFC 8656) ----
add_library(stt_turn INTERFACE)
add_library(stt::turn ALIAS stt_turn)
target_include_directories(stt_turn INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(stt_turn INTERFACE stt::stun)
target_compile_features(stt_turn INTERFACE cxx_std_20)

# ---- OpenSSL crypto backend ----
if(STT_CRYPTO STREQUAL "openssl")
    find_package(OpenSSL REQUIRED)
    add_library(stt_openssl_crypto src/openssl_crypto.cpp)
    add_library(stt::crypto::openssl ALIAS stt_openssl_crypto)
    target_link_libraries(stt_openssl_crypto
        PUBLIC stt::crypto
        PRIVATE OpenSSL::Crypto)
    target_compile_features(stt_openssl_crypto PUBLIC cxx_std_20)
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
