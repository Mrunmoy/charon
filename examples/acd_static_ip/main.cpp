// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief RFC 5227 IPv4 Address Conflict Detection (ACD) example with fallback to an alternate IP.

#include "charon/acd/acd_client.hpp"
#include "charon/netif/address.hpp"
#include "virtual_wire.hpp"

#include <cstdint>
#include <cstdio>

namespace
{

/// @brief Records RFC 5227 ACD lifecycle transitions for the device bring-up loop.
class acd_event_tracker final : public charon::acd::acd_observer
{
public:
    void on_acd_event(const charon::acd::acd_event event,
                      const charon::netif::ipv4_address addr) noexcept override
    {
        if (event == charon::acd::acd_event::conflict)
        {
            m_conflict_seen = true;
            m_conflict_ip = addr;
        }
        else if (event == charon::acd::acd_event::bound)
        {
            m_bound = true;
            m_bound_ip = addr;
        }
    }

    [[nodiscard]] bool conflict_seen() const noexcept
    {
        return m_conflict_seen;
    }

    [[nodiscard]] bool bound() const noexcept
    {
        return m_bound;
    }

    [[nodiscard]] charon::netif::ipv4_address bound_ip() const noexcept
    {
        return m_bound_ip;
    }

    [[nodiscard]] charon::netif::ipv4_address conflict_ip() const noexcept
    {
        return m_conflict_ip;
    }

private:
    bool m_conflict_seen{false};
    bool m_bound{false};
    charon::netif::ipv4_address m_conflict_ip{};
    charon::netif::ipv4_address m_bound_ip{};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x5566778899AABBCCULL);

    charon_examples::ipv4_node existing_host(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x05U, 0x01U}, clk,
                                             rng);
    charon_examples::ipv4_node new_device(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x05U, 0x02U}, clk, rng);

    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 0U, 0U);
    const auto contested_ip = charon::netif::ipv4_address::from_octets(169U, 254U, 10U, 1U);
    const auto fallback_ip = charon::netif::ipv4_address::from_octets(169U, 254U, 10U, 2U);

    // Existing host already owns 169.254.10.1; new device starts unconfigured (0.0.0.0).
    if (existing_host.init({contested_ip, mask, charon::netif::ipv4_address::any()}) !=
            charon::core::error::ok ||
        new_device.init({charon::netif::ipv4_address::any(), mask,
                         charon::netif::ipv4_address::any()}) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to initialize nodes\n");
        return 1;
    }

    // Attach RFC 5227 ACD client to the new device's ARP layer.
    charon::acd::acd_client acd({new_device.eth, clk, &rng});
    new_device.arp.set_observer(&acd);
    acd_event_tracker tracker;

    // 1. Attempt to claim 169.254.10.1 -> existing_host answers the ARP Probe -> conflict!
    if (acd.start(new_device.nif, contested_ip, &tracker) != charon::core::error::ok)
    {
        std::fprintf(stderr, "ACD start failed\n");
        return 1;
    }
    for (int step = 0; step < 20 && !tracker.conflict_seen(); ++step)
    {
        clk.advance_ms(500U);
        if (acd.service(new_device.nif) != charon::core::error::ok)
        {
            return 1;
        }
        const size_t frames = charon_examples::pump_wire(new_device, existing_host);
        if (frames > 0U && tracker.conflict_seen())
        {
            break;
        }
    }
    if (!tracker.conflict_seen() || tracker.conflict_ip() != contested_ip)
    {
        std::fprintf(stderr, "Expected ACD conflict on 169.254.10.1\n");
        return 1;
    }

    // 2. Fall back to 169.254.10.2 -> 3 uncontested ARP Probes + ANNOUNCE_WAIT -> bound!
    if (acd.start(new_device.nif, fallback_ip, &tracker) != charon::core::error::ok)
    {
        std::fprintf(stderr, "ACD fallback start failed\n");
        return 1;
    }
    for (int step = 0; step < 30 && !tracker.bound(); ++step)
    {
        clk.advance_ms(500U);
        if (acd.service(new_device.nif) != charon::core::error::ok)
        {
            return 1;
        }
        const size_t frames = charon_examples::pump_wire(new_device, existing_host);
        if (frames == 0U && tracker.bound())
        {
            break;
        }
    }
    if (!tracker.bound() || tracker.bound_ip() != fallback_ip)
    {
        std::fprintf(stderr, "Expected ACD to bind fallback IP 169.254.10.2\n");
        return 1;
    }

    // Apply the conflict-free address to the network interface.
    if (new_device.nif.set_ipv4_config({fallback_ip, mask, charon::netif::ipv4_address::any()}) !=
        charon::core::error::ok)
    {
        return 1;
    }

    std::printf("[acd_static_ip] OK: detected conflict on 169.254.10.1, bound 169.254.10.2 "
                "(probes=%u, announcements=%u, conflicts=%u)\n",
                acd.stats().probes_sent, acd.stats().announcements_sent,
                acd.stats().conflicts_detected);
    return 0;
}
