// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file mdns_responder.hpp
/// @brief Zero-allocation RFC 6762 mDNS / RFC 6763 DNS-SD responder and querier over
///        @ref charon::udp::udp_layer and optional @ref charon::igmp::igmp_layer.

#pragma once

#include "charon/core/error.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/mdns/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::mdns
{

/// @brief Non-owning observer notified of inbound mDNS / DNS-SD answer records.
class mdns_observer
{
public:
    /// @brief Invoked for each decoded Resource Record in an inbound mDNS response.
    /// @param rr Decoded record (A, PTR, SRV, TXT, etc.; valid only during this callback).
    virtual void on_mdns_record(const resource_record& rr) noexcept = 0;

protected:
    ~mdns_observer() noexcept = default;
};

/// @brief DNS-SD service registration descriptor (RFC 6763).
struct service_entry
{
    std::string_view instance_name{};    ///< Instance label (e.g. "charon-node", no dots).
    std::string_view service_type{};     ///< Service type FQDN (e.g. "_http._tcp.local").
    uint16_t port{0U};                   ///< Non-zero TCP/UDP service port.
    std::span<const uint8_t> txt_data{}; ///< Optional RFC 6763 length-prefixed TXT bytes.
};

/// @brief Injected dependencies for @ref mdns_responder.
struct mdns_deps
{
    udp::udp_layer& udp;              ///< Underlying UDP layer.
    igmp::igmp_layer* igmp{nullptr};  ///< Optional IGMPv2 layer for joining 224.0.0.251.
    mdns_observer* observer{nullptr}; ///< Optional observer for discovered records.
};

/// @brief Cumulative mDNS responder statistics.
struct mdns_stats
{
    uint32_t rx_queries{0U};   ///< Valid mDNS query messages processed.
    uint32_t rx_responses{0U}; ///< Valid mDNS response messages processed.
    uint32_t rx_malformed{0U}; ///< Malformed mDNS datagrams dropped.
    uint32_t tx_queries{0U};   ///< Outbound mDNS queries transmitted.
    uint32_t tx_responses{0U}; ///< Outbound mDNS responses/announcements transmitted.
    uint32_t tx_truncated{0U}; ///< Outbound query replies that hit @ref k_max_packet_size.
    uint32_t tx_errors{0U};    ///< Outbound UDP or IGMP cleanup errors.
};

/// @brief Zero-allocation RFC 6762 mDNS responder and RFC 6763 DNS-SD advertiser/querier.
class mdns_responder final : public udp::datagram_observer
{
public:
    /// @brief Fixed compile-time capacity of registered DNS-SD services.
    static constexpr size_t k_max_services = 4U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an mDNS responder with injected UDP, optional IGMP, and optional observer.
    /// @param deps Non-owning references/pointers to lower layers and observer.
    explicit mdns_responder(mdns_deps deps) noexcept;

    mdns_responder(const mdns_responder&) = delete;
    mdns_responder& operator=(const mdns_responder&) = delete;
    mdns_responder(mdns_responder&&) = delete;
    mdns_responder& operator=(mdns_responder&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return true if the responder is started and bound to UDP port 5353.
    [[nodiscard]] bool active() const noexcept;

    /// @brief Return the configured `.local` hostname, or empty if inactive.
    [[nodiscard]] std::string_view hostname() const noexcept;

    /// @brief Return the number of registered DNS-SD services.
    [[nodiscard]] size_t service_count() const noexcept;

    /// @brief Return cumulative mDNS statistics.
    [[nodiscard]] const mdns_stats& stats() const noexcept;

    // ── lifecycle & service API ──────────────────────────────

    /// @brief Start the mDNS responder for @p hostname_local on @p nif.
    /// @param nif Network interface (must have a configured IPv4 address and outlive active state).
    /// @param hostname_local Hostname ending in `.local` (e.g. "sensor.local").
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error start(netif::network_interface& nif,
                                    std::string_view hostname_local) noexcept;

    /// @brief Send RFC 6762 Section 10.1 goodbye records (TTL=0), unbind UDP 5353, and leave IGMP.
    /// @return @ref core::error::ok or the first error encountered.
    [[nodiscard]] core::error stop() noexcept;

    /// @brief Register a DNS-SD service to advertise and answer PTR/SRV/TXT queries for.
    /// @param svc Service instance name, type, port, and optional TXT payload.
    /// @return @ref core::error::ok, @ref core::error::invalid_argument, or
    ///         @ref core::error::table_full.
    [[nodiscard]] core::error register_service(const service_entry& svc) noexcept;

    /// @brief Broadcast an unsolicited mDNS announcement (A + registered PTR/SRV/TXT records).
    /// @return @ref core::error::ok or an error code (including @ref core::error::invalid_length
    ///         if the registered services exceed @ref k_max_packet_size).
    [[nodiscard]] core::error announce() noexcept;

    /// @brief Send an mDNS multicast query to `224.0.0.251:5353`.
    /// @param name Domain name or service type to query (e.g. "peer.local" or "_http._tcp.local").
    /// @param type Requested RR type (A, PTR, SRV, TXT, or ANY).
    /// @param unicast_response Request unicast reply via RFC 6762 Section 5.4 QU bit.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error query(std::string_view name, rr_type type,
                                    bool unicast_response = false) noexcept;

    // ── udp::datagram_observer interface ─────────────────────

    /// @brief Process an inbound mDNS query or response datagram on UDP port 5353.
    /// @param info Source/destination addressing metadata.
    /// @param payload Raw mDNS message bytes.
    void on_udp_datagram(const udp::datagram_info& info,
                         std::span<const uint8_t> payload) noexcept override;

private:
    struct stored_service
    {
        bool used{false};
        std::array<char, k_max_name_len> fqdn{};
        size_t fqdn_len{0U};
        std::array<char, k_max_name_len> service_type{};
        size_t service_type_len{0U};
        uint16_t port{0U};
        std::array<uint8_t, k_max_txt_len> txt{};
        size_t txt_len{0U};

        [[nodiscard]] std::string_view fqdn_view() const noexcept
        {
            return std::string_view(fqdn.data(), fqdn_len);
        }

        [[nodiscard]] std::string_view type_view() const noexcept
        {
            return std::string_view(service_type.data(), service_type_len);
        }

        [[nodiscard]] std::span<const uint8_t> txt_view() const noexcept
        {
            return std::span<const uint8_t>(txt.data(), txt_len);
        }
    };

    [[nodiscard]] core::error send_records(uint32_t host_ttl_s, uint32_t service_ttl_s) noexcept;
    void handle_query(const udp::datagram_info& info, const message_header& hdr,
                      std::span<const uint8_t> payload) noexcept;
    void handle_response(const message_header& hdr, std::span<const uint8_t> payload) noexcept;
    [[nodiscard]] core::error send_udp_packet(netif::ipv4_address dst_ip, uint16_t dst_port,
                                              std::span<const uint8_t> bytes) noexcept;

    mdns_deps m_deps;
    mdns_stats m_stats{};

    bool m_active{false};
    bool m_igmp_joined{false};
    netif::network_interface* m_nif{nullptr};
    std::array<char, k_max_name_len> m_hostname{};
    size_t m_hostname_len{0U};

    std::array<stored_service, k_max_services> m_services{};
    size_t m_service_count{0U};

    // Reusable TX/RX scratch buffers (avoid large stack allocations inside UDP RX callbacks).
    std::array<uint8_t, k_max_packet_size> m_tx_buf{};
    question m_rx_question{};
    resource_record m_rx_record{};
};

} // namespace charon::mdns
