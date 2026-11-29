// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/packet.hpp"

#include <algorithm>

namespace charon::arp
{

// ── codec ────────────────────────────────────────────────────

core::error write_packet(const packet& pkt, const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_packet_size)
    {
        return core::error::invalid_length;
    }

    const std::span<uint8_t, k_packet_size> raw = out.first<k_packet_size>();
    core::store_be16(raw.subspan<detail::k_htype_offset, 2U>(), k_htype_ethernet);
    core::store_be16(raw.subspan<detail::k_ptype_offset, 2U>(), k_ptype_ipv4);
    raw[detail::k_hlen_offset] = k_hlen_ethernet;
    raw[detail::k_plen_offset] = k_plen_ipv4;
    core::store_be16(raw.subspan<detail::k_op_offset, 2U>(), static_cast<uint16_t>(pkt.op));
    const std::span<uint8_t, detail::k_mac_len> sha =
        raw.subspan<detail::k_sha_offset, detail::k_mac_len>();
    const std::span<uint8_t, detail::k_mac_len> tha =
        raw.subspan<detail::k_tha_offset, detail::k_mac_len>();
    std::copy(pkt.sender_mac.octets.begin(), pkt.sender_mac.octets.end(), sha.begin());
    core::store_be32(raw.subspan<detail::k_spa_offset, 4U>(), pkt.sender_ip.value);
    std::copy(pkt.target_mac.octets.begin(), pkt.target_mac.octets.end(), tha.begin());
    core::store_be32(raw.subspan<detail::k_tpa_offset, 4U>(), pkt.target_ip.value);
    return core::error::ok;
}

} // namespace charon::arp
