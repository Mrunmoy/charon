// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file tcp_tls_transport.hpp
/// @brief Zero-allocation @ref charon::tls::ciphertext_transport adapter over
///        @ref charon::tcp::tcp_layer.

#pragma once

#include "charon/netif/network_interface.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/tls_session.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::tls
{

/// @brief Bridges @ref ciphertext_transport directly onto a @ref charon::tcp::tcp_layer handle.
class tcp_ciphertext_transport final : public ciphertext_transport
{
public:
    /// @brief Construct a transport bound to @p tcp, @p nif, and @p handle.
    /// @param tcp    Underlying TCP layer (must outlive this adapter).
    /// @param nif    Network interface used for segment transmission.
    /// @param handle Active TCP connection handle (may be updated via @ref set_handle).
    tcp_ciphertext_transport(tcp::tcp_layer& tcp, netif::network_interface& nif,
                             const tcp::connection_handle handle = {}) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_handle(handle)
    {
    }

    /// @brief Update the bound TCP connection handle (e.g. after passive accept).
    /// @param handle New TCP connection handle.
    void set_handle(const tcp::connection_handle handle) noexcept
    {
        m_handle = handle;
    }

    /// @brief Return the currently bound TCP connection handle.
    [[nodiscard]] tcp::connection_handle handle() const noexcept
    {
        return m_handle;
    }

    /// @copydoc ciphertext_transport::send_ciphertext
    [[nodiscard]] core::result<size_t>
    send_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
    {
        if (!m_handle.valid())
        {
            return core::error::not_connected;
        }
        return m_tcp.send(m_nif, m_handle, ciphertext);
    }

private:
    tcp::tcp_layer& m_tcp;
    netif::network_interface& m_nif;
    tcp::connection_handle m_handle{};
};

} // namespace charon::tls
