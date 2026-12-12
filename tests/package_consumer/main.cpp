// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Standalone out-of-tree consumer verifying installed charon CMake package targets.

#include "charon/arp/arp_layer.hpp"
#include "charon/core/checksum.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/http/codec.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/mqtt/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/tls_session.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>

namespace
{

class loopback_driver final : public charon::pal::frame_driver
{
public:
    [[nodiscard]] charon::core::error
    send_frame(const std::span<const uint8_t> /*frame*/) noexcept override
    {
        ++m_tx_frames;
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::result<size_t>
    recv_frame(const std::span<uint8_t> /*dst*/) noexcept override
    {
        return charon::core::error::would_block;
    }

    [[nodiscard]] bool link_up() const noexcept override
    {
        return true;
    }

    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        return {0x02U, 0x00U, 0x00U, 0x00U, 0xCAU, 0xFEU};
    }

    [[nodiscard]] uint32_t tx_frames() const noexcept
    {
        return m_tx_frames;
    }

private:
    uint32_t m_tx_frames{0U};
};

class static_clock final : public charon::pal::monotonic_clock
{
public:
    [[nodiscard]] uint64_t now_ms() const noexcept override
    {
        return 1000U;
    }
};

class deterministic_entropy final : public charon::pal::entropy_source
{
public:
    [[nodiscard]] charon::core::error fill_bytes(const std::span<uint8_t> out) noexcept override
    {
        for (size_t i = 0U; i < out.size(); ++i)
        {
            out[i] = static_cast<uint8_t>(i + 1U);
        }
        return charon::core::error::ok;
    }
};

} // namespace

int main()
{
    // Verify core RFC 1071 checksum linkage from libcharon_core.a.
    static constexpr std::array<uint8_t, 20> k_ipv4_hdr{
        0x45U, 0x00U, 0x00U, 0x73U, 0x00U, 0x00U, 0x40U, 0x00U, 0x40U, 0x11U,
        0xB8U, 0x61U, 0xC0U, 0xA8U, 0x00U, 0x01U, 0xC0U, 0xA8U, 0x00U, 0xC7U};
    const uint16_t cksum = charon::core::internet_checksum(k_ipv4_hdr);
    if (cksum != 0U)
    {
        std::fprintf(stderr, "package_consumer: unexpected checksum 0x%04x\n", cksum);
        return 1;
    }

    // Verify packet pool, netif, Ethernet, ARP, IPv4, ICMP, UDP, and TCP instantiation from
    // installed headers and static archives with zero external dependencies.
    loopback_driver driver{};
    static_clock clock{};
    deterministic_entropy entropy{};
    charon::core::packet_pool<1600U, 4U, 16U> pool{};
    charon::core::event_bus<8U, 8U> bus{};

    charon::netif::network_interface netif(0U, {driver, pool, bus});
    const charon::netif::ipv4_config ip_cfg{
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U),
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U),
    };
    if (netif.set_ipv4_config(ip_cfg) != charon::core::error::ok)
    {
        std::fprintf(stderr, "package_consumer: set_ipv4_config failed\n");
        return 2;
    }

    charon::eth::ethernet_layer eth{};
    charon::arp::arp_layer arp({eth, bus, clock});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::icmp::icmp_layer icmp(ipv4);
    charon::udp::udp_layer udp({ipv4, &entropy});
    charon::tcp::tcp_layer tcp({ipv4, clock, &entropy});

    if (eth.register_handler(charon::eth::ethertype::arp, arp) != charon::core::error::ok ||
        eth.register_handler(charon::eth::ethertype::ipv4, ipv4) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::icmp, icmp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::udp, udp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::tcp, tcp) != charon::core::error::ok)
    {
        std::fprintf(stderr, "package_consumer: handler registration failed\n");
        return 3;
    }

    auto pkt = pool.acquire(64U);
    if (!pkt.has_value())
    {
        std::fprintf(stderr, "package_consumer: packet_pool acquire failed\n");
        return 4;
    }

    // Verify TLS interface header availability.
    static_assert(sizeof(charon::tls::tls_config) > 0U);

    // Verify IPv6/ICMPv6, HTTP, and MQTT symbols link cleanly.
    charon::ipv6::ipv6_layer ipv6({eth});
    charon::icmpv6::icmpv6_layer icmpv6({eth, ipv6, clock});
    (void)icmpv6;

    std::printf("charon_package_consumer: PASS (pool_free=%zu, tx=%u)\n", pool.available(),
                driver.tx_frames());
    return 0;
}
