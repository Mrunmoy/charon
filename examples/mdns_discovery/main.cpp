// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief ZeroConf mDNS / DNS-SD (.local) service advertisement and discovery example.

#include "charon/igmp/igmp_layer.hpp"
#include "charon/mdns/mdns_responder.hpp"
#include "charon/netif/address.hpp"
#include "virtual_wire.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <string_view>

namespace
{

/// @brief Collects discovered mDNS / DNS-SD records from the LAN.
class discovery_observer final : public charon::mdns::mdns_observer
{
public:
    void on_mdns_record(const charon::mdns::resource_record& rr) noexcept override
    {
        if (rr.type == static_cast<uint16_t>(charon::mdns::rr_type::a) && rr.ttl_s > 0U)
        {
            m_resolved_ip = rr.a_addr;
            m_got_a = true;
        }
        else if (rr.type == static_cast<uint16_t>(charon::mdns::rr_type::ptr) && rr.ttl_s > 0U)
        {
            m_got_ptr = true;
        }
        else if (rr.type == static_cast<uint16_t>(charon::mdns::rr_type::srv) && rr.ttl_s > 0U)
        {
            m_service_port = rr.srv.port;
            m_got_srv = true;
        }
        ++m_total_records;
    }

    [[nodiscard]] bool got_a() const noexcept
    {
        return m_got_a;
    }
    [[nodiscard]] bool got_ptr() const noexcept
    {
        return m_got_ptr;
    }
    [[nodiscard]] bool got_srv() const noexcept
    {
        return m_got_srv;
    }
    [[nodiscard]] uint16_t service_port() const noexcept
    {
        return m_service_port;
    }
    [[nodiscard]] charon::netif::ipv4_address resolved_ip() const noexcept
    {
        return m_resolved_ip;
    }
    [[nodiscard]] uint32_t total_records() const noexcept
    {
        return m_total_records;
    }

private:
    charon::netif::ipv4_address m_resolved_ip{};
    uint16_t m_service_port{0U};
    uint32_t m_total_records{0U};
    bool m_got_a{false};
    bool m_got_ptr{false};
    bool m_got_srv{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x778899AABBCCDDEEULL);

    charon_examples::ipv4_node device(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x07U, 0x01U}, clk, rng);
    charon_examples::ipv4_node browser(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x07U, 0x02U}, clk, rng);

    const auto device_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 50U);
    const auto browser_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 10U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    if (device.init({device_ip, mask, browser_ip}) != charon::core::error::ok ||
        browser.init({browser_ip, mask, browser_ip}) != charon::core::error::ok)
    {
        return 1;
    }

    // Attach IGMPv2 multicast filters so both nodes receive 224.0.0.251 (mDNS).
    charon::igmp::igmp_layer dev_igmp({device.ipv4, clk, &rng});
    charon::igmp::igmp_layer brw_igmp({browser.ipv4, clk, &rng});
    if (device.ipv4.register_handler(charon::ipv4::protocol::igmp, dev_igmp) !=
            charon::core::error::ok ||
        browser.ipv4.register_handler(charon::ipv4::protocol::igmp, brw_igmp) !=
            charon::core::error::ok)
    {
        return 1;
    }
    device.ipv4.set_multicast_filter(&dev_igmp);
    browser.ipv4.set_multicast_filter(&brw_igmp);

    // Device starts mDNS responder as "sensor.local" and advertises its HTTP status service.
    charon::mdns::mdns_responder dev_mdns({device.udp, &dev_igmp, nullptr});
    if (dev_mdns.start(device.nif, "sensor.local") != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to start device mDNS responder\n");
        return 1;
    }

    // RFC 6763 length-prefixed TXT record: "\x0cpath=/status".
    constexpr std::array<uint8_t, 13U> k_txt = {
        12U, 'p', 'a', 't', 'h', '=', '/', 's', 't', 'a', 't', 'u', 's',
    };
    const charon::mdns::service_entry http_svc{"sensor-01", "_http._tcp.local", 80U, k_txt};
    if (dev_mdns.register_service(http_svc) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to register DNS-SD service\n");
        return 1;
    }

    // Browser starts its own mDNS querier with a discovery observer.
    discovery_observer obs;
    charon::mdns::mdns_responder brw_mdns({browser.udp, &brw_igmp, &obs});
    if (brw_mdns.start(browser.nif, "controller.local") != charon::core::error::ok)
    {
        return 1;
    }

    // 1. Browse for "_http._tcp.local" services and query "sensor.local" A record.
    if (brw_mdns.query("_http._tcp.local", charon::mdns::rr_type::ptr) != charon::core::error::ok ||
        brw_mdns.query("sensor.local", charon::mdns::rr_type::a) != charon::core::error::ok)
    {
        return 1;
    }
    if (charon_examples::pump_wire(browser, device) == 0U)
    {
        std::fprintf(stderr, "No mDNS frames exchanged\n");
        return 1;
    }

    if (!obs.got_ptr() || !obs.got_srv() || !obs.got_a() || obs.service_port() != 80U ||
        obs.resolved_ip() != device_ip)
    {
        std::fprintf(stderr, "mDNS discovery incomplete (ptr=%d srv=%d a=%d port=%u)\n",
                     obs.got_ptr() ? 1 : 0, obs.got_srv() ? 1 : 0, obs.got_a() ? 1 : 0,
                     static_cast<unsigned>(obs.service_port()));
        return 1;
    }

    // 2. Clean shutdown sends RFC 6762 goodbye packets (TTL=0) and leaves 224.0.0.251.
    if (dev_mdns.stop() != charon::core::error::ok || brw_mdns.stop() != charon::core::error::ok)
    {
        return 1;
    }

    std::printf("[mdns_discovery] OK: discovered sensor.local -> %u.%u.%u.%u:%u (%u RRs)\n",
                obs.resolved_ip().octet(0U), obs.resolved_ip().octet(1U),
                obs.resolved_ip().octet(2U), obs.resolved_ip().octet(3U),
                static_cast<unsigned>(obs.service_port()), obs.total_records());
    return 0;
}
