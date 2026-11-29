// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file tls_credentials.hpp
/// @brief Shared role and PEM credential configuration for @ref charon::tls backends.

#pragma once

#include <cstdint>
#include <string_view>

namespace charon::tls
{

/// @brief Endpoint role of a concrete TLS session.
enum class tls_role : uint8_t
{
    client = 0U, ///< Initiates ClientHello and verifies the server certificate.
    server       ///< Responds to ClientHello and presents its own certificate chain.
};

/// @brief Non-owning PEM credential views supplied to a TLS backend before handshaking.
///
/// All views must remain valid for the duration of @ref tls_session::start_handshake.
/// Backends copy/parse the credentials into their own internal structures during setup.
struct tls_credentials
{
    std::string_view ca_cert_pem{}; ///< Trusted root CA certificate(s) in PEM format.
    std::string_view
        own_cert_pem{};             ///< Endpoint certificate (chain) in PEM format (server / mTLS).
    std::string_view own_key_pem{}; ///< Endpoint private key in PEM format (server / mTLS).
};

} // namespace charon::tls
