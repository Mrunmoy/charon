// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file test_certs.hpp
/// @brief Test-only self-signed ECDSA P-256 CA and server certificates for TLS integration tests.

#pragma once

#include <string_view>

namespace charon::tls::test_certs
{

/// @brief Common Name / DNS SAN encoded in @ref k_server_cert_pem.
inline constexpr std::string_view k_server_hostname = "test.charon.local";

/// @brief Test-only ECDSA P-256 root CA certificate (valid 2024-01-01 to 2049-12-31).
inline constexpr std::string_view k_ca_cert_pem =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBhDCCASugAwIBAgICEAAwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOQ2hhcm9u\n"
    "IFRlc3QgQ0EwHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMjM1OTU5WjAZMRcwFQYD\n"
    "VQQDDA5DaGFyb24gVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBeJ\n"
    "GiM4r99Dl5S5HwQmmxwpbkM0AVubcuSt40oDN6+y8+/yIyIf1PVzrwfqWBYkpa4N\n"
    "LjeMOwcLaQGXaD7Z5xyjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD\n"
    "AgEGMB0GA1UdDgQWBBRQP3LQ6YS4ukjXiu4Nr++ePrylATAfBgNVHSMEGDAWgBRQ\n"
    "P3LQ6YS4ukjXiu4Nr++ePrylATAKBggqhkjOPQQDAgNHADBEAiBMWf+tqNNo2pdw\n"
    "YDwkz1qGQECB7wrx5LceGNih6SRUsQIgfLeOvafnORB+uXi1E5yIUpJO24bkJBef\n"
    "WOWMWZU3hmI=\n"
    "-----END CERTIFICATE-----\n";

/// @brief Test-only ECDSA P-256 server certificate signed by @ref k_ca_cert_pem.
inline constexpr std::string_view k_server_cert_pem =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBtzCCAV2gAwIBAgICEAEwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOQ2hhcm9u\n"
    "IFRlc3QgQ0EwHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMjM1OTU5WjAcMRowGAYD\n"
    "VQQDDBF0ZXN0LmNoYXJvbi5sb2NhbDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\n"
    "BOcQ0q0VmUn75NSwcdr0gwPoBjjGaSYZYhQNpqxD7qotIURtrPJZl2Kg0lU/e8Nl\n"
    "zD+8TYbyI7np4FcFz7AvkaqjgZEwgY4wCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMC\n"
    "BaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHAYDVR0RBBUwE4IRdGVzdC5jaGFyb24u\n"
    "bG9jYWwwHQYDVR0OBBYEFDC+/BPrCos4y8teh+v0soZhP3EYMB8GA1UdIwQYMBaA\n"
    "FFA/ctDphLi6SNeK7g2v754+vKUBMAoGCCqGSM49BAMCA0gAMEUCIGluJMNupYYL\n"
    "CuV5f6MoWy/VRBlGXzQEt0WCIQHlTXUuAiEAuyL7yngt/+dJxla+e2i9V1/Sw5dU\n"
    "oDWq2G5hGiCWclU=\n"
    "-----END CERTIFICATE-----\n";

/// @brief Test-only ECDSA P-256 private key matching @ref k_server_cert_pem.
inline constexpr std::string_view k_server_key_pem =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIKFhfw8C4yZWIa+H4qmpWC/LmsUw/mtJ9xaOvp+7adzmoAoGCCqGSM49\n"
    "AwEHoUQDQgAE5xDSrRWZSfvk1LBx2vSDA+gGOMZpJhliFA2mrEPuqi0hRG2s8lmX\n"
    "YqDSVT97w2XMP7xNhvIjuengVwXPsC+Rqg==\n"
    "-----END EC PRIVATE KEY-----\n";

/// @brief Unrelated test-only CA certificate for negative trust-chain verification tests.
inline constexpr std::string_view k_untrusted_ca_cert_pem =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBkDCCATWgAwIBAgICEAIwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ2hhcm9u\n"
    "IFVudHJ1c3RlZCBDQTAeFw0yNDAxMDEwMDAwMDBaFw00OTEyMzEyMzU5NTlaMB4x\n"
    "HDAaBgNVBAMME0NoYXJvbiBVbnRydXN0ZWQgQ0EwWTATBgcqhkjOPQIBBggqhkjO\n"
    "PQMBBwNCAAS8JG65iYEDRs0C3Wur7Yg6B1w0TQtjHIx56FwPv3nz+8VAtlAATkj8\n"
    "IP+WgXzniD+enu5UrHjQ8J8Xos/EVzLJo2MwYTAPBgNVHRMBAf8EBTADAQH/MA4G\n"
    "A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUuJD+oCGt2CeOL7ysq5wY2gd7Y+wwHwYD\n"
    "VR0jBBgwFoAUuJD+oCGt2CeOL7ysq5wY2gd7Y+wwCgYIKoZIzj0EAwIDSQAwRgIh\n"
    "ANwend2fmHUxUxYFLt5Fw1ACIdOuBBoyHa0ABarGQcKDAiEAvs5vSw17z/8sRj6v\n"
    "vU0JWP5IaGEe2W7RhsMi2MrfJk0=\n"
    "-----END CERTIFICATE-----\n";

} // namespace charon::tls::test_certs
