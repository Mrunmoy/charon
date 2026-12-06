// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief UDP multicast group join/receive/leave example using @ref charon::igmp::igmp_layer.

#include "charon/igmp/igmp_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/udp/udp_layer.hpp"
#include "virtual_wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

namespace
{

/// @brief Counts multicast telemetry beacons received on a subscribed UDP port.
class beacon_receiver final : public charon::udp::datagram_observer
{
public:
    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        m_last_group = info.dst_ip;
        const size_t copy_len = (payload.size() < m_last.size()) ? payload.size() : m_last.size();
        if (copy_len > 0U)
        {
            std::memcpy(m_last.data(), payload.data(), copy_len);
        }
        m_last_len = copy_len;
        ++m_count;
    }

    [[nodiscard]] uint32_t count() const noexcept
    {
        return m_count;
    }

    [[nodiscard]] std::string_view last_payload() const noexcept
    {
        return {m_last.data(), m_last_len};
    }

    [[nodiscard]] charon::netif::ipv4_address last_group() const noexcept
    {
        return m_last_group;
    }

private:
    charon::netif::ipv4_address m_last_group{};
    std::array<char, 64U> m_last{};
    size_t m_last_len{0U};
    uint32_t m_count{0U};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x2233445566778899ULL);

    charon_examples::ipv4_node publisher(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x02U, 0x01U}, clk, rng);
    charon_examples::ipv4_node subscriber(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x02U, 0x02U}, clk, rng);

    const auto pub_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 10U);
    const auto sub_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 20U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    const auto mcast_group = charon::netif::ipv4_address::from_octets(239U, 255U, 42U, 1U);
    constexpr uint16_t k_beacon_port = 5500U;

    if (publisher.init({pub_ip, mask, pub_ip}) != charon::core::error::ok ||
        subscriber.init({sub_ip, mask, pub_ip}) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to initialize nodes\n");
        return 1;
    }

    // Attach IGMPv2 to subscriber's IPv4 layer as both protocol handler and multicast filter.
    charon::igmp::igmp_layer igmp({subscriber.ipv4, clk, &rng});
    if (subscriber.ipv4.register_handler(charon::ipv4::protocol::igmp, igmp) !=
        charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to register IGMP handler\n");
        return 1;
    }
    subscriber.ipv4.set_multicast_filter(&igmp);

    beacon_receiver receiver;
    if (!subscriber.udp.bind({k_beacon_port, charon::netif::ipv4_address::any(), receiver}))
    {
        std::fprintf(stderr, "Failed to bind multicast UDP port\n");
        return 1;
    }

    const auto send_beacon = [&](const std::string_view text) noexcept -> bool
    {
        const auto bytes =
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size());
        const charon::udp::send_params params{k_beacon_port, mcast_group, k_beacon_port, 1U, true};
        if (publisher.udp.send(publisher.nif, params, bytes) != charon::core::error::ok)
        {
            return false;
        }
        return charon_examples::pump_wire(publisher, subscriber) > 0U;
    };

    // 1. Before joining the group, IPv4 filters out the multicast datagram.
    if (!send_beacon("beacon-before-join") || receiver.count() != 0U)
    {
        std::fprintf(stderr, "Expected multicast to be filtered prior to join_group\n");
        return 1;
    }

    // 2. Join 239.255.42.1 (emits unsolicited IGMPv2 Membership Report) and receive beacons.
    if (igmp.join_group(subscriber.nif, mcast_group) != charon::core::error::ok)
    {
        std::fprintf(stderr, "IGMP join_group failed\n");
        return 1;
    }
    if (charon_examples::pump_wire(subscriber, publisher) == 0U)
    {
        std::fprintf(stderr, "Expected unsolicited IGMPv2 report frame\n");
        return 1;
    }

    if (!send_beacon("sensor-node-1:ok") || !send_beacon("sensor-node-2:ok") ||
        receiver.count() != 2U || receiver.last_group() != mcast_group ||
        receiver.last_payload() != "sensor-node-2:ok")
    {
        std::fprintf(stderr, "Expected 2 multicast beacons after join_group, got %u\n",
                     receiver.count());
        return 1;
    }

    // 3. Leave group (emits IGMPv2 Leave Group) and confirm subsequent beacons are filtered.
    if (igmp.leave_group(subscriber.nif, mcast_group) != charon::core::error::ok)
    {
        std::fprintf(stderr, "IGMP leave_group failed\n");
        return 1;
    }
    if (charon_examples::pump_wire(subscriber, publisher) == 0U)
    {
        std::fprintf(stderr, "Expected IGMPv2 Leave Group frame\n");
        return 1;
    }
    if (!send_beacon("beacon-after-leave") || receiver.count() != 2U)
    {
        std::fprintf(stderr, "Expected multicast to be filtered after leave_group\n");
        return 1;
    }

    std::printf("[udp_multicast_igmp] OK: received %u beacons on 239.255.42.1:%u "
                "(IGMP reports=%u, leaves=%u)\n",
                receiver.count(), static_cast<unsigned>(k_beacon_port), igmp.stats().tx_reports,
                igmp.stats().tx_leaves);
    return 0;
}
