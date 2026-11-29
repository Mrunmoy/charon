// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file reassembly.hpp
/// @brief Zero-allocation RFC 815 IPv4 fragment reassembler with strict overlap rejection.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::ipv4
{

/// @brief Tuning parameters for @ref fragment_reassembler.
struct reassembly_config
{
    uint32_t timeout_ms{30000U}; ///< Maximum age of an incomplete datagram in milliseconds.
};

/// @brief Cumulative IPv4 fragment reassembly counters.
struct reassembly_stats
{
    uint32_t fragments_received{0U};           ///< Total fragment payloads fed into reassembler.
    uint32_t datagrams_reassembled{0U};        ///< Complete datagrams successfully reassembled.
    uint32_t fragments_dropped_malformed{0U};  ///< Fragments dropped for invalid length/alignment.
    uint32_t fragments_dropped_overlap{0U};    ///< Fragments/slots dropped on byte overlap.
    uint32_t fragments_dropped_table_full{0U}; ///< Fragments dropped when all slots are busy.
    uint32_t fragments_dropped_oversize{0U};   ///< Fragments exceeding @ref k_max_datagram_size.
    uint32_t reassembly_timeouts{0U};          ///< Incomplete datagram slots evicted on timeout.
};

/// @brief Zero-allocation RFC 815 hole-list IPv4 fragment reassembler.
/// @note Rejects any overlapping or conflicting fragment (discarding the entire in-progress
///       datagram) to defend against Teardrop and ambiguous-overlap evasion attacks.
class fragment_reassembler
{
public:
    /// @brief Fixed compile-time capacity of concurrent incomplete IPv4 datagrams.
    static constexpr size_t k_max_slots = 4U;

    /// @brief Maximum reassembled IPv4 payload length in bytes.
    static constexpr size_t k_max_datagram_size = 1500U;

    /// @brief Maximum number of disjoint RFC 815 holes tracked per in-progress datagram.
    static constexpr size_t k_max_holes = 8U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a fragment reassembler using @p clock for timeout eviction.
    /// @param clock Monotonic millisecond clock.
    /// @param cfg Optional timeout configuration.
    explicit fragment_reassembler(pal::monotonic_clock& clock, reassembly_config cfg = {}) noexcept;

    fragment_reassembler(const fragment_reassembler&) = delete;
    fragment_reassembler& operator=(const fragment_reassembler&) = delete;
    fragment_reassembler(fragment_reassembler&&) = delete;
    fragment_reassembler& operator=(fragment_reassembler&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative reassembly statistics.
    [[nodiscard]] const reassembly_stats& stats() const noexcept;

    /// @brief Return the number of currently active incomplete reassembly slots.
    [[nodiscard]] size_t active_slots() const noexcept;

    // ── operations ───────────────────────────────────────────

    /// @brief Evict all incomplete datagrams older than @ref reassembly_config::timeout_ms.
    /// @return Number of expired slots evicted.
    size_t expire_timeouts() noexcept;

    /// @brief Feed a single IPv4 fragment payload into the reassembly table.
    /// @param nif Receiving network interface (used to allocate the completed @ref
    ///            core::packet_lease).
    /// @param hdr Decoded IPv4 header of the fragment.
    /// @param frag_payload IPv4 payload slice (IPv4 header already stripped, Ethernet pad trimmed).
    /// @return Completed @ref core::packet_lease containing the full reassembled L4 payload,
    ///         @ref core::error::would_block if buffered and still incomplete, or an error code.
    [[nodiscard]] core::result<core::packet_lease>
    feed(netif::network_interface& nif, const header& hdr,
         std::span<const uint8_t> frag_payload) noexcept;

private:
    struct hole
    {
        uint16_t first{0U}; ///< Inclusive start offset in bytes.
        uint16_t last{0U};  ///< Exclusive end offset in bytes.
    };

    struct slot
    {
        bool active{false};
        core::interface_id if_id{0U};
        netif::ipv4_address src{};
        netif::ipv4_address dst{};
        uint16_t identification{0U};
        uint8_t proto{0U};
        bool have_final{false};
        uint16_t total_length{0U};
        core::timestamp_ms created_ms{0U};
        std::array<hole, k_max_holes> holes{};
        size_t hole_count{0U};
        std::array<uint8_t, k_max_datagram_size> data{};
    };

    void clear_slot(slot& s) noexcept;
    [[nodiscard]] slot* find_or_allocate_slot(core::interface_id if_id, const header& hdr,
                                              core::timestamp_ms now_ms) noexcept;

    pal::monotonic_clock& m_clock;
    reassembly_config m_cfg;
    reassembly_stats m_stats{};
    std::array<slot, k_max_slots> m_slots{};
};

} // namespace charon::ipv4
