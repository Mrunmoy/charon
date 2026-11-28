// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/linux_platform.hpp"

#include <unistd.h>

#include <cstdio>
#include <utility>

int main(const int argc, char* const* const argv)
{
    const char* const tap_name = (argc > 1) ? argv[1] : "tap0";

    charon::pal::linux_adapter::linux_clock clk;
    charon::pal::linux_adapter::linux_tap_driver tap;
    const charon::core::error open_err = tap.open(tap_name);
    if (open_err != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to open TAP '%s': %s\n", tap_name,
                     charon::core::to_string(open_err).data());
        return 1;
    }

    charon::core::packet_pool<1600U, 16U, 64U> pool;
    charon::core::event_bus<8U, 32U> bus;
    charon::netif::network_interface nif(0U, {tap, pool, bus});

    const charon::netif::ipv4_config cfg{
        charon::netif::ipv4_address::from_octets(10U, 42U, 0U, 2U),
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
        charon::netif::ipv4_address::from_octets(10U, 42U, 0U, 1U),
    };
    const charon::core::error cfg_err = nif.set_ipv4_config(cfg);
    if (cfg_err != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to configure IPv4: %s\n",
                     charon::core::to_string(cfg_err).data());
        return 1;
    }

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::icmp::icmp_layer icmp(ipv4);

    const charon::core::error reg_arp = eth.register_handler(charon::eth::ethertype::arp, arp);
    const charon::core::error reg_ip = eth.register_handler(charon::eth::ethertype::ipv4, ipv4);
    const charon::core::error reg_icmp = ipv4.register_handler(charon::ipv4::protocol::icmp, icmp);
    if (reg_arp != charon::core::error::ok || reg_ip != charon::core::error::ok ||
        reg_icmp != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to register protocol handlers\n");
        return 1;
    }

    std::printf("charon listening on %s at 10.42.0.2/24 (Ctrl-C to quit)\n", tap_name);

    for (;;)
    {
        charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
        if (rx)
        {
            const charon::core::error rx_err = eth.on_rx(nif, std::move(rx.value()));
            if (rx_err != charon::core::error::ok &&
                rx_err != charon::core::error::unsupported_protocol)
            {
                std::fprintf(stderr, "RX error: %s\n", charon::core::to_string(rx_err).data());
            }
        }
        else if (rx.err() == charon::core::error::would_block)
        {
            const charon::core::error arp_err = arp.service(nif);
            if (arp_err != charon::core::error::ok)
            {
                std::fprintf(stderr, "ARP service error: %s\n",
                             charon::core::to_string(arp_err).data());
            }
            if (bus.dispatch() == 0U)
            {
                ::usleep(1000U);
            }
        }
        else
        {
            std::fprintf(stderr, "poll_rx error: %s\n", charon::core::to_string(rx.err()).data());
            if (rx.err() == charon::core::error::io_error ||
                rx.err() == charon::core::error::link_down)
            {
                return 1;
            }
        }
    }
}
