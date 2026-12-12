// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Bare-metal entry point for Charon PYNQ-Z2 (Zynq-7020 GEM0) physical Ethernet qualification.

#include "platform_pynq.hpp"
#include "qual_app.hpp"

#include "hephaestus/hal/platform_clock.hpp"
#include <mbedtls/memory_buffer_alloc.h>

#include <cstdint>

namespace
{

// Static 256 KiB Mbed TLS buffer allocator pool (0 libc heap allocations).
alignas(16) unsigned char s_mbedtls_pool[256U * 1024U];

// Static platform and application singletons (placed in .bss, 0 heap usage).
pynq_qual::pynq_clock s_clock{};
pynq_qual::pynq_entropy s_entropy{};
pynq_qual::tracked_packet_pool s_pool{};
pynq_qual::pynq_gem_driver s_gem{};

} // namespace

int main()
{
    pynq_qual::stack_paint_canary();
    pynq_qual::pmu_init();
    s_clock.init();
    pynq_qual::uart_console_init();

    // Initialize Mbed TLS static buffer allocator before any TLS context construction.
    mbedtls_memory_buffer_alloc_init(s_mbedtls_pool, sizeof(s_mbedtls_pool));

    pynq_qual::uart_printf(
        "\r\n============================================================\r\n"
        "Charon Bare-Metal Physical Ethernet Qualification (PYNQ-Z2)\r\n"
        "CPU=%u Hz  Stack=%u B  MbedTLS-Pool=%u B\r\n"
        "============================================================\r\n",
        static_cast<unsigned>(system_core_clock),
        static_cast<unsigned>(pynq_qual::stack_total_bytes()),
        static_cast<unsigned>(sizeof(s_mbedtls_pool)));

    if (!s_gem.init(s_clock))
    {
        pynq_qual::uart_puts("[FATAL] GEM0 init failed\r\n");
        while (true)
        {
            __asm volatile("wfe");
        }
    }

    const auto mac = s_gem.mac_address();
    const std::uint64_t mac_seed =
        (static_cast<std::uint64_t>(mac[0]) << 40U) | (static_cast<std::uint64_t>(mac[1]) << 32U) |
        (static_cast<std::uint64_t>(mac[2]) << 24U) | (static_cast<std::uint64_t>(mac[3]) << 16U) |
        (static_cast<std::uint64_t>(mac[4]) << 8U) | static_cast<std::uint64_t>(mac[5]);
    s_entropy.seed(mac_seed);

    pynq_qual::uart_printf(
        "[GEM0] PHY=%u link_up=%d MAC=%02x:%02x:%02x:%02x:%02x:%02x\r\n",
        static_cast<unsigned>(s_gem.phy_addr()), s_gem.link_up() ? 1 : 0,
        static_cast<unsigned>(mac[0]), static_cast<unsigned>(mac[1]),
        static_cast<unsigned>(mac[2]), static_cast<unsigned>(mac[3]),
        static_cast<unsigned>(mac[4]), static_cast<unsigned>(mac[5]));

    static pynq_qual::qual_app s_app(s_gem, s_clock, s_entropy, s_pool);
    if (!s_app.init())
    {
        pynq_qual::uart_puts("[FATAL] qual_app init failed\r\n");
        while (true)
        {
            __asm volatile("wfe");
        }
    }

    while (true)
    {
        s_app.poll();
    }
}
