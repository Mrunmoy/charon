// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Full IPv4 embedded device bring-up: DHCPv4 lease -> DNS resolution -> SNTP time sync.

#include "charon/core/byte_order.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dhcp/message.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/dns/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/sntp/sntp_client.hpp"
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

constexpr auto k_server_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
constexpr auto k_offered_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 50U);
constexpr auto k_subnet_mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
constexpr uint64_t k_server_unix_ms = 1796520000000ULL; // 2026-12-06 UTC

/// @brief Minimal in-memory DHCPv4 server (UDP port 67) answering DISCOVER/REQUEST.
class mini_dhcp_server final : public charon::udp::datagram_observer
{
public:
    explicit mini_dhcp_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const auto parsed = charon::dhcp::parse_message(payload);
        if (!parsed)
        {
            return;
        }
        const auto& req = parsed.value();
        charon::dhcp::message_type reply_type = charon::dhcp::message_type::offer;
        if (req.type == charon::dhcp::message_type::discover)
        {
            reply_type = charon::dhcp::message_type::offer;
        }
        else if (req.type == charon::dhcp::message_type::request)
        {
            reply_type = charon::dhcp::message_type::ack;
        }
        else
        {
            return;
        }

        std::array<uint8_t, 300U> out{};
        out[0] = static_cast<uint8_t>(charon::dhcp::bootp_op::reply);
        out[1] = 1U; // Ethernet
        out[2] = 6U; // MAC len
        charon::core::store_be32(std::span<uint8_t, 4U>(out.data() + 4U, 4U), req.xid);
        charon::core::store_be16(std::span<uint8_t, 2U>(out.data() + 10U, 2U), req.flags);
        charon::core::store_be32(std::span<uint8_t, 4U>(out.data() + 16U, 4U), k_offered_ip.value);
        std::memcpy(out.data() + 28U, req.chaddr.octets.data(), 6U);
        charon::core::store_be32(std::span<uint8_t, 4U>(out.data() + 236U, 4U),
                                 charon::dhcp::k_magic_cookie);

        size_t pos = 240U;
        const auto put_opt =
            [&](const charon::dhcp::option_code code, const std::span<const uint8_t> val) noexcept
        {
            out[pos++] = static_cast<uint8_t>(code);
            out[pos++] = static_cast<uint8_t>(val.size());
            std::memcpy(out.data() + pos, val.data(), val.size());
            pos += val.size();
        };

        const uint8_t msg_type_byte = static_cast<uint8_t>(reply_type);
        put_opt(charon::dhcp::option_code::message_type, {&msg_type_byte, 1U});

        std::array<uint8_t, 4U> ip_bytes{};
        charon::core::store_be32(ip_bytes, k_server_ip.value);
        put_opt(charon::dhcp::option_code::server_id, ip_bytes);
        put_opt(charon::dhcp::option_code::router, ip_bytes);
        put_opt(charon::dhcp::option_code::dns_server, ip_bytes);

        charon::core::store_be32(ip_bytes, k_subnet_mask.value);
        put_opt(charon::dhcp::option_code::subnet_mask, ip_bytes);

        std::array<uint8_t, 4U> lease_bytes{};
        charon::core::store_be32(lease_bytes, 3600U);
        put_opt(charon::dhcp::option_code::lease_time, lease_bytes);
        out[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::end);

        const charon::udp::send_params tx{charon::dhcp::k_server_port,
                                          charon::netif::ipv4_address::broadcast(),
                                          charon::dhcp::k_client_port};
        if (m_udp.send(info.nif, tx, out) != charon::core::error::ok)
        {
            m_had_error = true;
        }
    }

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::udp::udp_layer& m_udp;
    bool m_had_error{false};
};

/// @brief Minimal in-memory DNS server (UDP port 53) answering A queries with k_server_ip.
class mini_dns_server final : public charon::udp::datagram_observer
{
public:
    explicit mini_dns_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        if (payload.size() < charon::dns::k_header_size + 5U)
        {
            return;
        }
        std::array<char, charon::dns::k_max_name_len> name_buf{};
        size_t name_len = 0U;
        const auto after_qname = charon::dns::decode_name(payload, 12U, name_buf, name_len);
        if (!after_qname || after_qname.value() + 4U > payload.size())
        {
            return;
        }
        const size_t q_end = after_qname.value() + 4U;

        std::array<uint8_t, 256U> resp{};
        if (q_end + 16U > resp.size())
        {
            return;
        }
        std::memcpy(resp.data(), payload.data(), q_end);
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + 2U, 2U),
                                 0x8180U); // QR=1, RD=1, RA=1, RCODE=0
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + 4U, 2U), 1U);  // QDCOUNT=1
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + 6U, 2U), 1U);  // ANCOUNT=1
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + 8U, 2U), 0U);  // NSCOUNT=0
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + 10U, 2U), 0U); // ARCOUNT=0

        // Append A-record answer pointing to QNAME at offset 12 (0xC00C).
        size_t pos = q_end;
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + pos, 2U), 0xC00CU);
        pos += 2U;
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + pos, 2U),
                                 static_cast<uint16_t>(charon::dns::qtype::a));
        pos += 2U;
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + pos, 2U),
                                 static_cast<uint16_t>(charon::dns::qclass::in));
        pos += 2U;
        charon::core::store_be32(std::span<uint8_t, 4U>(resp.data() + pos, 4U), 300U); // TTL=300s
        pos += 4U;
        charon::core::store_be16(std::span<uint8_t, 2U>(resp.data() + pos, 2U), 4U); // RDLENGTH=4
        pos += 2U;
        charon::core::store_be32(std::span<uint8_t, 4U>(resp.data() + pos, 4U), k_server_ip.value);
        pos += 4U;

        const charon::udp::send_params tx{charon::dns::k_dns_port, info.src_ip, info.src_port};
        if (m_udp.send(info.nif, tx, std::span<const uint8_t>(resp.data(), pos)) !=
            charon::core::error::ok)
        {
            m_had_error = true;
        }
    }

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::udp::udp_layer& m_udp;
    bool m_had_error{false};
};

/// @brief Minimal in-memory Stratum-1 SNTPv4 server (UDP port 123).
class mini_sntp_server final : public charon::udp::datagram_observer
{
public:
    explicit mini_sntp_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const auto req = charon::sntp::parse_packet(payload);
        if (!req)
        {
            return;
        }
        charon::sntp::packet resp{};
        resp.leap_indicator = 0U;
        resp.version = 4U;
        resp.mode = 4U; // Server
        resp.stratum = 1U;
        resp.orig_ts = req.value().tx_ts;
        resp.rx_ts = charon::sntp::ntp_timestamp::from_unix_ms(k_server_unix_ms);
        resp.tx_ts = charon::sntp::ntp_timestamp::from_unix_ms(k_server_unix_ms + 2U);

        std::array<uint8_t, charon::sntp::k_packet_size> raw{};
        if (charon::sntp::write_packet(resp, raw) != charon::core::error::ok)
        {
            m_had_error = true;
            return;
        }
        const charon::udp::send_params tx{charon::sntp::k_server_port, info.src_ip, info.src_port};
        if (m_udp.send(info.nif, tx, raw) != charon::core::error::ok)
        {
            m_had_error = true;
        }
    }

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::udp::udp_layer& m_udp;
    bool m_had_error{false};
};

/// @brief Captures DHCP, DNS, and SNTP boot milestones.
class boot_observer final : public charon::dhcp::dhcp_observer,
                            public charon::dns::resolve_observer,
                            public charon::sntp::sntp_observer
{
public:
    void on_dhcp_event(const charon::dhcp::dhcp_event event,
                       const charon::dhcp::lease_info& lease) noexcept override
    {
        if (event == charon::dhcp::dhcp_event::lease_bound)
        {
            m_lease = lease;
            m_dhcp_done = true;
        }
    }

    void on_dns_result(const std::string_view /*hostname*/,
                       const charon::dns::resolve_result& result) noexcept override
    {
        if (result.status == charon::core::error::ok && result.address_count > 0U)
        {
            m_ntp_ip = result.addresses[0];
            m_dns_done = true;
        }
    }

    void on_sntp_sync(const charon::sntp::sync_result& res) noexcept override
    {
        m_sync = res;
        m_sntp_done = true;
    }

    void on_sntp_error(const charon::core::error /*err*/) noexcept override
    {
        m_sntp_err = true;
    }

    [[nodiscard]] bool dhcp_done() const noexcept
    {
        return m_dhcp_done;
    }
    [[nodiscard]] bool dns_done() const noexcept
    {
        return m_dns_done;
    }
    [[nodiscard]] bool sntp_done() const noexcept
    {
        return m_sntp_done;
    }
    [[nodiscard]] bool sntp_err() const noexcept
    {
        return m_sntp_err;
    }
    [[nodiscard]] const charon::dhcp::lease_info& lease() const noexcept
    {
        return m_lease;
    }
    [[nodiscard]] charon::netif::ipv4_address ntp_ip() const noexcept
    {
        return m_ntp_ip;
    }
    [[nodiscard]] const charon::sntp::sync_result& sync() const noexcept
    {
        return m_sync;
    }

private:
    charon::dhcp::lease_info m_lease{};
    charon::netif::ipv4_address m_ntp_ip{};
    charon::sntp::sync_result m_sync{};
    bool m_dhcp_done{false};
    bool m_dns_done{false};
    bool m_sntp_done{false};
    bool m_sntp_err{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x66778899AABBCCDDULL);

    charon_examples::ipv4_node lan_server(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x06U, 0x01U}, clk, rng);
    charon_examples::ipv4_node device(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x06U, 0x02U}, clk, rng);

    if (lan_server.init({k_server_ip, k_subnet_mask, k_server_ip}) != charon::core::error::ok ||
        device.init({charon::netif::ipv4_address::any(), charon::netif::ipv4_address::any(),
                     charon::netif::ipv4_address::any()}) != charon::core::error::ok)
    {
        return 1;
    }

    // Bind in-memory DHCP (67), DNS (53), and SNTP (123) responders on the LAN server.
    mini_dhcp_server dhcp_srv(lan_server.udp);
    mini_dns_server dns_srv(lan_server.udp);
    mini_sntp_server sntp_srv(lan_server.udp);
    const auto wildcard = charon::netif::ipv4_address::any();
    if (!lan_server.udp.bind({charon::dhcp::k_server_port, wildcard, dhcp_srv}) ||
        !lan_server.udp.bind({charon::dns::k_dns_port, k_server_ip, dns_srv}) ||
        !lan_server.udp.bind({charon::sntp::k_server_port, k_server_ip, sntp_srv}))
    {
        std::fprintf(stderr, "Failed to bind LAN server UDP ports\n");
        return 1;
    }

    // Device client stack: DHCPv4 + DNS + SNTP.
    boot_observer boot;
    charon::dhcp::dhcp_client dhcp({device.udp, clk, &rng});
    charon::dns::dns_resolver dns({device.udp, clk, &rng});
    charon::sntp::sntp_client sntp({device.udp, clk, &rng, &boot});

    // Step 1: Acquire IPv4 lease + DNS server via DHCPv4 DORA.
    if (dhcp.start(device.nif, &boot) != charon::core::error::ok ||
        charon_examples::pump_wire(device, lan_server) == 0U || !boot.dhcp_done())
    {
        std::fprintf(stderr, "DHCPv4 lease acquisition failed\n");
        return 1;
    }

    // Step 2: Configure DNS server from DHCP Option 6 and resolve pool.ntp.org.
    const std::span<const charon::netif::ipv4_address> dns_list(boot.lease().dns_servers.data(),
                                                                boot.lease().dns_count);
    if (dns.set_servers(dns_list) != charon::core::error::ok ||
        dns.resolve_a(device.nif, "pool.ntp.org", boot) != charon::core::error::ok ||
        charon_examples::pump_wire(device, lan_server) == 0U || !boot.dns_done())
    {
        std::fprintf(stderr, "DNS resolution failed\n");
        return 1;
    }

    // Step 3: Synchronize wall-clock time via SNTPv4 against the resolved IP.
    if (sntp.start_sync(device.nif, boot.ntp_ip()) != charon::core::error::ok ||
        charon_examples::pump_wire(device, lan_server) == 0U || !boot.sntp_done() ||
        boot.sntp_err())
    {
        std::fprintf(stderr, "SNTPv4 synchronization failed\n");
        return 1;
    }

    if (dhcp.stop() != charon::core::error::ok || dhcp_srv.had_error() || dns_srv.had_error() ||
        sntp_srv.had_error())
    {
        return 1;
    }

    const auto ip = boot.lease().address;
    std::printf("[dhcp_dns_sntp] OK: leased %u.%u.%u.%u -> resolved pool.ntp.org -> synced "
                "unix_ms=%llu (stratum=%u)\n",
                ip.octet(0U), ip.octet(1U), ip.octet(2U), ip.octet(3U),
                static_cast<unsigned long long>(boot.sync().unix_time_ms),
                static_cast<unsigned>(boot.sync().stratum));
    return 0;
}
