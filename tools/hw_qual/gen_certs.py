#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Deterministic ECDSA P-256 Test PKI generator for Charon HW qualification.

Generates:
  - ca.crt / ca.key                (Self-signed ECDSA P-256 test root CA)
  - host_server.crt / .key         (Host HTTPS server cert for 192.168.8.243 / charon.test.local)
  - device_server.crt / .key       (Embedded DUT HTTPS server cert)
  - hw_qual_test_certs.hpp         (C++20 header with constexpr std::string_view PEMs)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
from pathlib import Path
from typing import Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# SECP256R1 curve order n
_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

_NOT_BEFORE = dt.datetime(2025, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
_NOT_AFTER = dt.datetime(2036, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc)


def _derive_p256_key(label: str) -> ec.EllipticCurvePrivateKey:
    """Deterministically derive an ECDSA P-256 private key from a label string."""
    digest = hashlib.sha256(f"charon-hw-qual-pki-v1:{label}".encode("utf-8")).digest()
    val = (int.from_bytes(digest, "big") % (_P256_ORDER - 1)) + 1
    return ec.derive_private_key(val, ec.SECP256R1())


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _sha256_fp(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _build_ca(ca_key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Charon HW Qual"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Charon HW Qual Test CA"),
        ]
    )
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(0x4348524E0001)
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
    )
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())


def _build_server_cert(
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    server_key: ec.EllipticCurvePrivateKey,
    common_name: str,
    serial: int,
    dns_names: Sequence[str],
    ip_addrs: Sequence[str],
) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Charon HW Qual"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_names]
    for ip_str in ip_addrs:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(serial)
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
    )
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())


def _render_cpp_header(
    ca_pem: str,
    host_cert_pem: str,
    device_cert_pem: str,
    device_key_pem: str,
    ca_fp: str,
    host_fp: str,
    device_fp: str,
) -> str:
    return f"""// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
//
// AUTO-GENERATED by tools/hw_qual/gen_certs.py — TEST PKI ONLY (ECDSA P-256).
// DO NOT USE IN PRODUCTION.

#pragma once

#include <string_view>

namespace charon::hw_qual::certs
{{

inline constexpr std::string_view kCaCertSha256 = "{ca_fp}";
inline constexpr std::string_view kHostCertSha256 = "{host_fp}";
inline constexpr std::string_view kDeviceCertSha256 = "{device_fp}";

/// @brief Self-signed ECDSA P-256 test root CA for verifying host HTTPS server (:8443).
inline constexpr std::string_view kCaCertPem =
R"PEM({ca_pem})PEM";

/// @brief Host HTTPS server certificate (charon.test.local / 192.168.8.243).
inline constexpr std::string_view kHostCertPem =
R"PEM({host_cert_pem})PEM";

/// @brief Embedded DUT HTTPS server certificate (signed by kCaCertPem).
inline constexpr std::string_view kDeviceCertPem =
R"PEM({device_cert_pem})PEM";

/// @brief Embedded DUT HTTPS server ECDSA P-256 private key (PKCS#8 PEM).
inline constexpr std::string_view kDeviceKeyPem =
R"PEM({device_key_pem})PEM";

}} // namespace charon::hw_qual::certs
"""


def generate_pki(
    out_dir: Path,
    host_ip4: str = "192.168.8.243",
    host_ip6: str = "fd43:4852:4e00::243",
) -> Tuple[Path, Path, Path, Path]:
    """Generate test PKI PEM files and C++ header into `out_dir`.

    Returns (ca_crt, host_crt, host_key, cpp_header).
    """
    out_dir.mkdir(parents=True, exist_ok=True)

    ca_key = _derive_p256_key("ca-root-key")
    host_key = _derive_p256_key("host-server-key")
    device_key = _derive_p256_key("device-server-key")

    ca_cert = _build_ca(ca_key)
    host_cert = _build_server_cert(
        ca_cert=ca_cert,
        ca_key=ca_key,
        server_key=host_key,
        common_name="charon.test.local",
        serial=0x4348524E0002,
        dns_names=("charon.test.local", "localhost"),
        ip_addrs=(host_ip4, "127.0.0.1", host_ip6, "::1"),
    )
    device_cert = _build_server_cert(
        ca_cert=ca_cert,
        ca_key=ca_key,
        server_key=device_key,
        common_name="charon-device.test.local",
        serial=0x4348524E0003,
        dns_names=("charon-device.test.local", "charon.local", "localhost"),
        ip_addrs=("127.0.0.1",),
    )

    files = {
        "ca.crt": _pem_cert(ca_cert),
        "ca.key": _pem_key(ca_key),
        "host_server.crt": _pem_cert(host_cert),
        "host_server.key": _pem_key(host_key),
        "device_server.crt": _pem_cert(device_cert),
        "device_server.key": _pem_key(device_key),
    }
    for name, content in files.items():
        (out_dir / name).write_bytes(content)

    header = _render_cpp_header(
        ca_pem=files["ca.crt"].decode("ascii"),
        host_cert_pem=files["host_server.crt"].decode("ascii"),
        device_cert_pem=files["device_server.crt"].decode("ascii"),
        device_key_pem=files["device_server.key"].decode("ascii"),
        ca_fp=_sha256_fp(ca_cert),
        host_fp=_sha256_fp(host_cert),
        device_fp=_sha256_fp(device_cert),
    )
    header_path = out_dir / "hw_qual_test_certs.hpp"
    header_path.write_text(header, encoding="utf-8")

    return (
        out_dir / "ca.crt",
        out_dir / "host_server.crt",
        out_dir / "host_server.key",
        header_path,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Charon HW Qual ECDSA P-256 test PKI.")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "certs",
        help="Output directory for PEM files and hw_qual_test_certs.hpp",
    )
    parser.add_argument("--host-ip4", default="192.168.8.243", help="Host IPv4 SAN")
    parser.add_argument("--host-ip6", default="fd43:4852:4e00::243", help="Host IPv6 ULA SAN")
    args = parser.parse_args()

    ca_crt, host_crt, host_key, hdr = generate_pki(
        out_dir=args.out, host_ip4=args.host_ip4, host_ip6=args.host_ip6
    )
    print(f"Generated test PKI in {args.out}:")
    print(f"  CA cert:     {ca_crt}")
    print(f"  Host cert:   {host_crt}")
    print(f"  Host key:    {host_key}")
    print(f"  C++ header:  {hdr}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
