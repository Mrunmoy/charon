// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file address.hpp
/// @brief Strongly typed Layer-2 MAC and Layer-3 IPv4 address value types.

#pragma once

#include <array>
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

} // namespace charon::netif
