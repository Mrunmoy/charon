// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file address.hpp
/// @brief Strongly typed Layer-2 MAC and Layer-3 IPv4 address value types.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace charon::netif
{

/// @brief 48-bit IEEE 802 MAC address.
struct mac_address
{
    std::array<uint8_t, 6> octets{}; ///< Six address octets in transmission order.

    /// @brief Broadcast MAC address (ff:ff:ff:ff:ff:ff).
    [[nodiscard]] static constexpr mac_address broadcast() noexcept
    {
        return {{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU}};
    }

    /// @brief All-zero (unspecified) MAC address.
    [[nodiscard]] static constexpr mac_address zero() noexcept
    {
        return {{0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U}};
    }

    /// @brief Return true if this is the Ethernet broadcast address.
    [[nodiscard]] constexpr bool is_broadcast() const noexcept
    {
        return *this == broadcast();
    }

    /// @brief Return true if the group/multicast bit (LSB of octet 0) is set.
    [[nodiscard]] constexpr bool is_multicast() const noexcept
    {
        return (octets[0] & 0x01U) != 0U;
    }

    /// @brief Return true if all octets are zero.
    [[nodiscard]] constexpr bool is_zero() const noexcept
    {
        return *this == zero();
    }

    [[nodiscard]] constexpr bool operator==(const mac_address& other) const noexcept = default;
};

/// @brief 32-bit IPv4 address stored in host byte order.
struct ipv4_address
{
    uint32_t value{0}; ///< 32-bit address in host byte order (a.b.c.d -> a<<24 | ...).

    /// @brief Construct from four dotted-quad octets (a.b.c.d).
    [[nodiscard]] static constexpr ipv4_address
    from_octets(const uint8_t a, const uint8_t b, const uint8_t c, const uint8_t d) noexcept
    {
        return {(static_cast<uint32_t>(a) << 24U) | (static_cast<uint32_t>(b) << 16U) |
                (static_cast<uint32_t>(c) << 8U) | static_cast<uint32_t>(d)};
    }

    /// @brief Unspecified address (0.0.0.0).
    [[nodiscard]] static constexpr ipv4_address any() noexcept
    {
        return {0x00000000U};
    }

    /// @brief Limited broadcast address (255.255.255.255).
    [[nodiscard]] static constexpr ipv4_address broadcast() noexcept
    {
        return {0xFFFFFFFFU};
    }

    /// @brief Loopback address (127.0.0.1).
    [[nodiscard]] static constexpr ipv4_address loopback() noexcept
    {
        return from_octets(127U, 0U, 0U, 1U);
    }

    /// @brief Extract octet @p idx (0 = MSB, 3 = LSB).
    [[nodiscard]] constexpr uint8_t octet(const unsigned idx) const noexcept
    {
        return static_cast<uint8_t>((value >> ((3U - idx) * 8U)) & 0xFFU);
    }

    /// @brief Return true if this address is 0.0.0.0.
    [[nodiscard]] constexpr bool is_unspecified() const noexcept
    {
        return value == 0U;
    }

    /// @brief Return true if this address is 255.255.255.255.
    [[nodiscard]] constexpr bool is_limited_broadcast() const noexcept
    {
        return value == 0xFFFFFFFFU;
    }

    /// @brief Return true if this address is in 224.0.0.0/4 (RFC 1112).
    [[nodiscard]] constexpr bool is_multicast() const noexcept
    {
        return (value & 0xF0000000U) == 0xE0000000U;
    }

    /// @brief Return true if this address is in 127.0.0.0/8.
    [[nodiscard]] constexpr bool is_loopback() const noexcept
    {
        return (value & 0xFF000000U) == 0x7F000000U;
    }

    /// @brief Return true if @p other shares the same subnet under @p mask.
    [[nodiscard]] constexpr bool same_subnet(const ipv4_address other,
                                             const ipv4_address mask) const noexcept
    {
        return (value & mask.value) == (other.value & mask.value);
    }

    /// @brief Compute the directed subnet broadcast address under @p mask (RFC 922).
    [[nodiscard]] constexpr ipv4_address subnet_broadcast(const ipv4_address mask) const noexcept
    {
        return {(value & mask.value) | (~mask.value)};
    }

    /// @brief Return true if this address is the directed subnet broadcast of @p local / @p mask.
    /// @note Only applies to prefixes <= /30 (RFC 922 / RFC 3021).
    [[nodiscard]] constexpr bool is_directed_broadcast(const ipv4_address local,
                                                       const ipv4_address mask) const noexcept
    {
        return !local.is_unspecified() && !mask.is_unspecified() && (~mask.value) > 1U &&
               value == local.subnet_broadcast(mask).value;
    }

    [[nodiscard]] constexpr bool operator==(const ipv4_address& other) const noexcept = default;
};

/// @brief 128-bit IPv6 address stored in network byte order (RFC 4291).
struct ipv6_address
{
    std::array<uint8_t, 16> octets{}; ///< Sixteen address octets in transmission order.

    /// @brief Unspecified address (::).
    [[nodiscard]] static constexpr ipv6_address unspecified() noexcept
    {
        return {};
    }

    /// @brief Loopback address (::1).
    [[nodiscard]] static constexpr ipv6_address loopback() noexcept
    {
        ipv6_address addr{};
        addr.octets[15] = 1U;
        return addr;
    }

    /// @brief All-nodes link-local multicast address (ff02::1, RFC 4291 Section 2.7.1).
    [[nodiscard]] static constexpr ipv6_address all_nodes_link_local() noexcept
    {
        ipv6_address addr{};
        addr.octets[0] = 0xFFU;
        addr.octets[1] = 0x02U;
        addr.octets[15] = 0x01U;
        return addr;
    }

    /// @brief All-routers link-local multicast address (ff02::2, RFC 4291 Section 2.7.1).
    [[nodiscard]] static constexpr ipv6_address all_routers_link_local() noexcept
    {
        ipv6_address addr{};
        addr.octets[0] = 0xFFU;
        addr.octets[1] = 0x02U;
        addr.octets[15] = 0x02U;
        return addr;
    }

    /// @brief Derive a link-local IPv6 address from a 48-bit MAC via Modified EUI-64 (RFC 4291
    /// Appendix A).
    /// @param mac 48-bit IEEE 802 MAC address.
    /// @return Link-local address fe80::XXXX:XXff:feXX:XXXX with U/L bit inverted.
    [[nodiscard]] static constexpr ipv6_address
    from_eui64_link_local(const mac_address mac) noexcept
    {
        ipv6_address addr{};
        addr.octets[0] = 0xFEU;
        addr.octets[1] = 0x80U;
        addr.octets[8] = static_cast<uint8_t>(mac.octets[0] ^ 0x02U);
        addr.octets[9] = mac.octets[1];
        addr.octets[10] = mac.octets[2];
        addr.octets[11] = 0xFFU;
        addr.octets[12] = 0xFEU;
        addr.octets[13] = mac.octets[3];
        addr.octets[14] = mac.octets[4];
        addr.octets[15] = mac.octets[5];
        return addr;
    }

    /// @brief Compute the solicited-node multicast address ff02::1:ffXX:XXXX (RFC 4291
    /// Section 2.7.1).
    [[nodiscard]] constexpr ipv6_address solicited_node_multicast() const noexcept
    {
        ipv6_address addr{};
        addr.octets[0] = 0xFFU;
        addr.octets[1] = 0x02U;
        addr.octets[11] = 0x01U;
        addr.octets[12] = 0xFFU;
        addr.octets[13] = octets[13];
        addr.octets[14] = octets[14];
        addr.octets[15] = octets[15];
        return addr;
    }

    /// @brief Map an IPv6 multicast address to its Ethernet multicast MAC 33:33:XX:XX:XX:XX
    /// (RFC 2464 Section 7).
    [[nodiscard]] constexpr mac_address multicast_mac() const noexcept
    {
        return {{0x33U, 0x33U, octets[12], octets[13], octets[14], octets[15]}};
    }

    /// @brief Return true if this address is :: (all zeros).
    [[nodiscard]] constexpr bool is_unspecified() const noexcept
    {
        return *this == unspecified();
    }

    /// @brief Return true if this address is ::1.
    [[nodiscard]] constexpr bool is_loopback() const noexcept
    {
        return *this == loopback();
    }

    /// @brief Return true if this address is in ff00::/8 (RFC 4291 Section 2.7).
    [[nodiscard]] constexpr bool is_multicast() const noexcept
    {
        return octets[0] == 0xFFU;
    }

    /// @brief Return true if this address is in fe80::/10 (RFC 4291 Section 2.5.6).
    [[nodiscard]] constexpr bool is_link_local() const noexcept
    {
        return octets[0] == 0xFEU && (octets[1] & 0xC0U) == 0x80U;
    }

    /// @brief Return true if this address is in ff02::1:ff00:0/104.
    [[nodiscard]] constexpr bool is_solicited_node_multicast() const noexcept
    {
        return octets[0] == 0xFFU && octets[1] == 0x02U && octets[2] == 0U && octets[3] == 0U &&
               octets[4] == 0U && octets[5] == 0U && octets[6] == 0U && octets[7] == 0U &&
               octets[8] == 0U && octets[9] == 0U && octets[10] == 0U && octets[11] == 0x01U &&
               octets[12] == 0xFFU;
    }

    /// @brief Return true if @p other matches this address in the leading @p prefix_len bits.
    /// @param other Address to compare against.
    /// @param prefix_len Prefix length in bits (0..128; values > 128 are clamped to 128).
    [[nodiscard]] constexpr bool same_prefix(const ipv6_address& other,
                                             const uint8_t prefix_len) const noexcept
    {
        const uint8_t bits = (prefix_len > 128U) ? 128U : prefix_len;
        const size_t full_bytes = static_cast<size_t>(bits / 8U);
        for (size_t i = 0U; i < full_bytes; ++i)
        {
            if (octets[i] != other.octets[i])
            {
                return false;
            }
        }
        const uint8_t rem = static_cast<uint8_t>(bits % 8U);
        if (rem > 0U)
        {
            const uint8_t mask = static_cast<uint8_t>(0xFFU << (8U - rem));
            if ((octets[full_bytes] & mask) != (other.octets[full_bytes] & mask))
            {
                return false;
            }
        }
        return true;
    }

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const ipv6_address& other) const noexcept = default;
};

} // namespace charon::netif
