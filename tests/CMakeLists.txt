# Vendored single-header doctest, treated as a system include so its (rare)
# warnings are suppressed under -Werror.
add_library(stt_doctest INTERFACE)
target_include_directories(stt_doctest SYSTEM INTERFACE
    ${CMAKE_SOURCE_DIR}/third_party/doctest)

add_executable(stt_core_tests core_tests.cpp)
target_link_libraries(stt_core_tests PRIVATE stt::core stt_doctest)
target_compile_features(stt_core_tests PRIVATE cxx_std_20)
add_test(NAME stt_core_tests COMMAND stt_core_tests)
stt_coverage_track(stt_core_tests)

add_executable(stt_crypto_tests crypto_tests.cpp)
target_link_libraries(stt_crypto_tests PRIVATE stt::crypto stt::crypto::openssl stt_doctest)
target_compile_features(stt_crypto_tests PRIVATE cxx_std_20)
add_test(NAME stt_crypto_tests COMMAND stt_crypto_tests)
stt_coverage_track(stt_crypto_tests)

add_executable(stt_stun_tests stun_tests.cpp)
target_link_libraries(stt_stun_tests PRIVATE stt::stun stt::crypto::openssl stt_doctest)
target_compile_features(stt_stun_tests PRIVATE cxx_std_20)
add_test(NAME stt_stun_tests COMMAND stt_stun_tests)
stt_coverage_track(stt_stun_tests)

add_executable(stt_turn_tests turn_tests.cpp)
target_link_libraries(stt_turn_tests PRIVATE stt::turn stt::crypto::openssl stt_doctest)
target_compile_features(stt_turn_tests PRIVATE cxx_std_20)
add_test(NAME stt_turn_tests COMMAND stt_turn_tests)
stt_coverage_track(stt_turn_tests)

add_executable(stt_turn_client_tests turn_client_tests.cpp)
target_link_libraries(stt_turn_client_tests PRIVATE stt::turn stt::crypto::openssl stt_doctest)
target_compile_features(stt_turn_client_tests PRIVATE cxx_std_20)
add_test(NAME stt_turn_client_tests COMMAND stt_turn_client_tests)
stt_coverage_track(stt_turn_client_tests)

add_executable(stt_stun_client_tests stun_client_tests.cpp)
target_link_libraries(stt_stun_client_tests PRIVATE stt::stun stt::crypto::openssl stt_doctest)
target_compile_features(stt_stun_client_tests PRIVATE cxx_std_20)
add_test(NAME stt_stun_client_tests COMMAND stt_stun_client_tests)
stt_coverage_track(stt_stun_client_tests)

add_executable(stt_stun_server_tests stun_server_tests.cpp)
target_link_libraries(stt_stun_server_tests PRIVATE stt::stun stt::crypto::openssl stt_doctest)
target_compile_features(stt_stun_server_tests PRIVATE cxx_std_20)
add_test(NAME stt_stun_server_tests COMMAND stt_stun_server_tests)
stt_coverage_track(stt_stun_server_tests)

add_executable(stt_turn_server_tests turn_server_tests.cpp)
target_link_libraries(stt_turn_server_tests PRIVATE stt::turn stt::crypto::openssl stt_doctest)
target_compile_features(stt_turn_server_tests PRIVATE cxx_std_20)
add_test(NAME stt_turn_server_tests COMMAND stt_turn_server_tests)
stt_coverage_track(stt_turn_server_tests)

add_executable(stt_stun_uri_tests stun_uri_tests.cpp)
target_link_libraries(stt_stun_uri_tests PRIVATE stt::stun stt::crypto::openssl stt_doctest)
target_compile_features(stt_stun_uri_tests PRIVATE cxx_std_20)
add_test(NAME stt_stun_uri_tests COMMAND stt_stun_uri_tests)
stt_coverage_track(stt_stun_uri_tests)
