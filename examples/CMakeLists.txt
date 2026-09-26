#Examples / integration demo for the blocking - UDP transport adapter.
#Built only when - DSTT_BUILD_EXAMPLES = ON.The transport header is header - only
#(it lives under include / stt / transport and is covered by stt::core's include
#path), so these targets just link the protocol layers + the OpenSSL backend.

add_executable(stun_binding_client stun_binding_client.cpp) target_link_libraries(
    stun_binding_client PRIVATE stt::stun
        stt::crypto::openssl) target_compile_features(stun_binding_client PRIVATE cxx_std_20)

    add_executable(stun_server stun_server.cpp) target_link_libraries(
        stun_server PRIVATE
            stt::stun stt::crypto::openssl) target_compile_features(stun_server PRIVATE cxx_std_20)

#Loopback integration test : STUN client <->server over real loopback UDP.
        add_executable(stun_loopback_test stun_loopback_test.cpp) target_link_libraries(
            stun_loopback_test PRIVATE stt::stun stt::crypto::openssl)
            target_compile_features(stun_loopback_test PRIVATE cxx_std_20) target_link_libraries(
                stun_loopback_test PRIVATE
                    Threads::Threads) add_test(NAME stun_loopback_test COMMAND stun_loopback_test)

#TURN integration test against a real coturn server(env - configurable via
#STT_COTURN_HOST / PORT / USER / PASS / REALM; skips with exit 77 if coturn is
#not reachable).Uses the TURN client + blocking - UDP adapter + real OpenSSL.
                add_executable(turn_coturn_test turn_coturn_test.cpp)
                    target_link_libraries(turn_coturn_test PRIVATE stt::turn stt::crypto::openssl)
                        target_compile_features(turn_coturn_test PRIVATE cxx_std_20)
                            add_test(NAME turn_coturn_test COMMAND turn_coturn_test)

#TURN echo loopback integration : runs our own TurnServerAgent(with a real relay
#adapter) in a thread and a TurnClient in the main thread over loopback UDP with
#real OpenSSL.Self - contained — no external coturn required.Exercises the
#full client + server stack : Allocate / 401 - reauth, CreatePermission, ChannelBind,
#client->peer->client ChannelData echo, Refresh, Delete.
                                add_executable(turn_echo turn_echo.cpp) target_link_libraries(
                                    turn_echo PRIVATE stt::turn stt::stun stt::crypto::openssl)
                                    target_compile_features(turn_echo PRIVATE cxx_std_20)
                                        target_link_libraries(turn_echo PRIVATE Threads::Threads)
                                            add_test(NAME turn_echo COMMAND turn_echo)
