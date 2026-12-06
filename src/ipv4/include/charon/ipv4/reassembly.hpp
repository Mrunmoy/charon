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

/// @brief Completed IPv4 datagram returned by @ref fragment_reassembler::feed.
struct reassembled_datagram
{
    header hdr{};               ///< Reassembled header derived from the offset-0 fragment.
    core::packet_lease payload; ///< Owned buffer containing the full reassembled L4 payload.
};

/// @brief Cumulative IPv4 fragment reassembly counters.
struct reassembly_stats
{
    uint32_t fragments_received{0U};           ///< Total fragment payloads fed into reassembler.
    uint32_t datagrams_reassembled{0U};        ///< Complete datagrams successfully reassembled.
    uint32_t fragments_dropped_malformed{0U};  ///< Fragments dropped for invalid length/alignment.
    uint32_t fragments_dropped_overlap{0U};    ///< Fragments/slots dropped on byte overlap.
    uint32_t fragments_dropped_oversize{0U};   ///< Fragments exceeding @ref k_max_datagram_size.
    uint32_t fragments_dropped_hole_limit{0U}; ///< Slots dropped when @ref k_max_holes is exceeded.
    uint32_t datagrams_dropped_no_buffer{0U};  ///< Completed datagrams dropped on pool exhaustion.
    uint32_t slots_evicted{0U};                ///< Oldest active slots evicted under slot pressure.
    uint32_t reassembly_timeouts{0U};          ///< Incomplete datagram slots evicted on timeout.
};

/// @def CHARON_IPV4_REASSEMBLY_MAX_SIZE
/// @brief Maximum reassembled IPv4 L4 payload size in bytes (propagated PUBLIC by CMake).
/// @note Cross-compiled builds default to 1500 B to conserve static RAM (`k_max_slots *
///       k_max_datagram_size`); host builds default to 4096 B. Set to 4096U via CMake cache on
///       embedded targets that need oversized fragmented ICMP echo (e.g. `ping -s 3000`).
#ifndef CHARON_IPV4_REASSEMBLY_MAX_SIZE
#define CHARON_IPV4_REASSEMBLY_MAX_SIZE 1500U
#endif

/// @brief Zero-allocation RFC 815 hole-list IPv4 fragment reassembler.
/// @note Rejects any overlapping or conflicting fragment (discarding the entire in-progress
///       datagram) to defend against Teardrop and ambiguous-overlap evasion attacks.
/// @note Integrator checklist for fragmented IPv4 / oversized ICMP echo (e.g. `ping -s 3000`):
///       1. Own a @ref fragment_reassembler whose lifetime exceeds @ref ipv4_layer.
///       2. Attach it via @ref ipv4_layer::set_reassembler (when null, all fragments are dropped
///          and counted in @ref ipv4_stats::rx_fragments_dropped).
///       3. Call @ref expire_timeouts on every poll/service tick so stale slots are reclaimed.
///       4. Ensure `CHARON_IPV4_REASSEMBLY_MAX_SIZE` exceeds the largest expected L4 payload
///          (3000 B ICMP echo requires >= 3008 B; set `-DCHARON_IPV4_REASSEMBLY_MAX_SIZE=4096U`
///          on cross-compiled targets, which default to 1500 B).
///       5. Size the interface @ref core::packet_pool buffer >= @ref k_max_datagram_size + L2/L3
///          headroom (e.g. `k_max_datagram_size + 64` bytes).
///       6. Feed a true wall-time @ref pal::monotonic_clock (accelerated clocks trigger premature
///          @ref reassembly_stats::reassembly_timeouts).
class fragment_reassembler
{
public:
    /// @brief Fixed compile-time capacity of concurrent incomplete IPv4 datagrams.
    static constexpr size_t k_max_slots = 4U;

    /// @brief Maximum reassembled IPv4 payload length in bytes (excluding L2/L3 headers).
    static constexpr size_t k_max_datagram_size = CHARON_IPV4_REASSEMBLY_MAX_SIZE;
    static_assert(k_max_datagram_size >= 576U && k_max_datagram_size <= 65515U,
                  "CHARON_IPV4_REASSEMBLY_MAX_SIZE must be in [576, 65515]");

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
    /// @return Completed @ref reassembled_datagram containing the offset-0 header and full L4
    ///         payload, @ref core::error::would_block if buffered and still incomplete,
    ///         @ref core::error::invalid_length if the fragment exceeds @ref k_max_datagram_size,
    ///         @ref core::error::malformed_packet on alignment/overlap error, or
    ///         @ref core::error::no_buffer on hole-table or packet-pool exhaustion.
    [[nodiscard]] core::result<reassembled_datagram>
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
        uint8_t first_dscp_ecn{0U};
        uint8_t first_ttl{k_default_ttl};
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
