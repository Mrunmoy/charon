// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Bare-metal / RTOS PAL integration skeleton for porting Charon to an MCU or custom NIC.
///
/// Replace the three PAL adapters below (mcu_frame_driver, mcu_monotonic_clock, mcu_entropy_source)
/// with your hardware Ethernet MAC/DMA, hardware timer (SysTick/DWT/TIM), and TRNG peripheral.

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <utility>

namespace
{

/// @brief Example hardware Ethernet MAC driver implementing @ref charon::pal::frame_driver.
/// @note Replace send_frame/recv_frame with your DMA descriptor ring read/write routines.
class mcu_frame_driver final : public charon::pal::frame_driver
{
public:
    explicit constexpr mcu_frame_driver(const std::array<uint8_t, 6> mac) noexcept
        : m_mac(mac)
    {
    }

    [[nodiscard]] charon::core::error
    send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        if (!m_link_up)
        {
            return charon::core::error::link_down;
        }
        if (frame.size() > m_last_tx.size())
        {
            return charon::core::error::invalid_length;
        }
        std::memcpy(m_last_tx.data(), frame.data(), frame.size());
        m_last_tx_len = frame.size();
        ++m_tx_count;
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::result<size_t>
    recv_frame(const std::span<uint8_t> dst) noexcept override
    {
        if (!m_rx_ready)
        {
            return charon::core::error::would_block;
        }
        if (m_rx_len > dst.size())
        {
            return charon::core::error::invalid_length;
        }
        std::memcpy(dst.data(), m_rx_buf.data(), m_rx_len);
        m_rx_ready = false;
        return m_rx_len;
    }

    [[nodiscard]] bool link_up() const noexcept override
    {
        return m_link_up;
    }

    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        return m_mac;
    }

    /// @brief Stage a simulated inbound Ethernet frame (simulates an RX DMA interrupt).
    void stage_rx_frame(const std::span<const uint8_t> frame) noexcept
    {
        if (frame.size() <= m_rx_buf.size())
        {
            std::memcpy(m_rx_buf.data(), frame.data(), frame.size());
            m_rx_len = frame.size();
            m_rx_ready = true;
        }
    }

    [[nodiscard]] uint32_t tx_count() const noexcept
    {
        return m_tx_count;
    }

    [[nodiscard]] size_t last_tx_len() const noexcept
    {
        return m_last_tx_len;
    }

private:
    std::array<uint8_t, 6> m_mac;
    bool m_link_up{true};
    std::array<uint8_t, 1600U> m_rx_buf{};
    size_t m_rx_len{0U};
    bool m_rx_ready{false};
    std::array<uint8_t, 1600U> m_last_tx{};
    size_t m_last_tx_len{0U};
    uint32_t m_tx_count{0U};
};

/// @brief Example hardware monotonic millisecond clock (e.g., SysTick / TIM2 / DWT).
/// @note Must track real elapsed milliseconds; never fabricate jumps on fast polls.
class mcu_monotonic_clock final : public charon::pal::monotonic_clock
{
public:
    [[nodiscard]] charon::core::timestamp_ms now_ms() const noexcept override
    {
        return m_ticks_ms;
    }

    void on_systick_1ms() noexcept
    {
        ++m_ticks_ms;
    }

private:
    charon::core::timestamp_ms m_ticks_ms{0U};
};

/// @brief Example hardware TRNG adapter (replace xorshift with your MCU's RNG peripheral).
class mcu_entropy_source final : public charon::pal::entropy_source
{
public:
    [[nodiscard]] charon::core::error fill_bytes(const std::span<uint8_t> out) noexcept override
    {
        for (uint8_t& byte : out)
        {
            m_state ^= m_state << 13U;
            m_state ^= m_state >> 17U;
            m_state ^= m_state << 5U;
            byte = static_cast<uint8_t>(m_state & 0xFFU);
        }
        return charon::core::error::ok;
    }

private:
    uint32_t m_state{0xA5C39127U};
};

} // namespace

int main()
{
    // 1. Caller-owned PAL adapters and static packet pool (0 B heap, 0 B library static RAM).
    mcu_frame_driver nic({0x02U, 0xCAU, 0xFEU, 0x00U, 0x00U, 0x01U});
    mcu_monotonic_clock clk;
    mcu_entropy_source rng;
    charon::core::packet_pool<1600U, 16U, 16U> pool;
    charon::core::event_bus<8U, 16U> bus;

    // 2. Network interface + static IPv4 configuration.
    charon::netif::network_interface nif(0U, {nic, pool, bus});
    const charon::netif::ipv4_config ip_cfg{
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 50U),
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 1U),
    };
    if (nif.set_ipv4_config(ip_cfg) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to configure IPv4\n");
        return 1;
    }

    // 3. Stack layers wired by explicit dependency injection.
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::icmp::icmp_layer icmp(ipv4);
    charon::udp::udp_layer udp({ipv4, &rng});

    if (eth.register_handler(charon::eth::ethertype::arp, arp) != charon::core::error::ok ||
        eth.register_handler(charon::eth::ethertype::ipv4, ipv4) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::icmp, icmp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::udp, udp) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to register protocol handlers\n");
        return 1;
    }

    // 4. Simulate an inbound ARP request asking "Who has 192.168.1.50? Tell 192.168.1.1".
    std::array<uint8_t, 42U> arp_req{};
    charon::eth::frame_header eth_hdr{};
    eth_hdr.dst = charon::netif::mac_address::broadcast();
    eth_hdr.src = charon::netif::mac_address({0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0xAAU});
    eth_hdr.type = static_cast<uint16_t>(charon::eth::ethertype::arp);
    if (charon::eth::write_header(eth_hdr, std::span<uint8_t>(arp_req).subspan(0U, 14U)) !=
        charon::core::error::ok)
    {
        return 1;
    }

    charon::arp::packet arp_pkt{};
    arp_pkt.op = charon::arp::opcode::request;
    arp_pkt.sender_mac = eth_hdr.src;
    arp_pkt.sender_ip = charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 1U);
    arp_pkt.target_ip = ip_cfg.address;
    if (charon::arp::write_packet(arp_pkt, std::span<uint8_t>(arp_req).subspan(14U, 28U)) !=
        charon::core::error::ok)
    {
        return 1;
    }
    nic.stage_rx_frame(arp_req);

    // 5. Bare-metal superloop iteration (poll RX -> service timers -> dispatch events).
    for (int tick = 0; tick < 5; ++tick)
    {
        charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
        if (rx)
        {
            const charon::core::error rx_err = eth.on_rx(nif, std::move(rx.value()));
            if (rx_err != charon::core::error::ok)
            {
                std::fprintf(stderr, "RX error: %s\n", charon::core::to_string(rx_err).data());
                return 1;
            }
        }
        if (arp.service(nif) != charon::core::error::ok)
        {
            return 1;
        }
        while (bus.dispatch() > 0U)
        {
        }
        clk.on_systick_1ms();
    }

    if (nic.tx_count() != 1U || arp.stats().tx_replies != 1U)
    {
        std::fprintf(stderr, "Expected 1 ARP reply, got tx=%u replies=%u\n", nic.tx_count(),
                     arp.stats().tx_replies);
        return 1;
    }

    std::printf("[baremetal_pal_skeleton] OK: processed ARP request and sent %zu-byte ARP reply "
                "(pool free: %zu/%zu)\n",
                nic.last_tx_len(), pool.available(), pool.capacity());
    return 0;
}
