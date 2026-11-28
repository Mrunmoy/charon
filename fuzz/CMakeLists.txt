# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Cross-module parser fuzz harness (explicit exception to the per-module <module>/tests/ layout
# so a single harness can exercise all wire parsers together under ASan/UBSan and libFuzzer).

set(_charon_fuzz_deps
    charon::arp
    charon::core
    charon::dhcp
    charon::dns
    charon::eth
    charon::http
    charon::icmpv6
    charon::igmp
    charon::ipv4
    charon::ipv6
    charon::netif
    charon::sntp
    charon::tcp
    charon::udp
)

charon_tests_enabled(fuzz _fuzz_gtest_on)
if(_fuzz_gtest_on)
    charon_add_test_executable(test_fuzz_parsers
        SOURCES
            test_fuzz_parsers.cpp
        DEPS
            ${_charon_fuzz_deps}
    )
endif()

if(CHARON_ENABLE_LIBFUZZER AND NOT CMAKE_CROSSCOMPILING)
    add_executable(fuzz_parsers_libfuzzer fuzz_parsers_libfuzzer.cpp)
    target_compile_features(fuzz_parsers_libfuzzer PRIVATE cxx_std_20)
    charon_apply_warnings(fuzz_parsers_libfuzzer)
    target_compile_options(fuzz_parsers_libfuzzer PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize=vptr)
    target_link_options(fuzz_parsers_libfuzzer PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize=vptr)
    target_link_libraries(fuzz_parsers_libfuzzer PRIVATE ${_charon_fuzz_deps})
endif()
