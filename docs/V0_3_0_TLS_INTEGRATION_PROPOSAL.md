# Charon v0.3.0 Proposal: TLS Integration & Cryptographic Architecture Improvements

> **Status:** Design Proposal (Deferred from `v0.2.1` security maintenance release; **not implemented** in `v0.2.1`).

## 1. Purpose

Charon `v0.2.1` delivers a focused security maintenance update (Mbed TLS `v3.6.3` → `v3.6.8` LTS + secure zeroization and lifecycle cleanup in `mbedtls_session`) while strictly preserving existing public APIs, CMake build contracts, and zero-dependency core packaging.

Integrating Charon alongside sibling security libraries (such as **Aegis**) and preparing for the **March 2027** end-of-life of Mbed TLS 3.6 LTS motivates six architectural improvements proposed for **`v0.3.0`**.

---

## 2. Proposed v0.3.0 Improvements

### 2.1 Externally Supplied Mbed TLS Package Consumption

- **Current Limitation (`v0.2.1`):** When `CHARON_ENABLE_MBEDTLS=ON`, [`src/tls/CMakeLists.txt`](../src/tls/CMakeLists.txt) always builds Mbed TLS internally via `FetchContent` or `CHARON_MBEDTLS_SOURCE_DIR`. Downstream integrators that already build or install Mbed TLS (e.g., via `find_package(MbedTLS CONFIG)` or a superbuild shared with Aegis) cannot cleanly inject prebuilt/imported targets without risking duplicate symbol definitions or mismatched compile definitions.
- **Proposed `v0.3.0` Design:**
  - Support `CHARON_ALLOW_EXISTING_MBEDTLS=ON` (default `ON` when `TARGET mbedtls` or `TARGET MbedTLS::mbedtls` already exists in the CMake graph).
  - Support `CHARON_USE_EXTERNAL_MBEDTLS=ON` to resolve an installed package via `find_package(MbedTLS CONFIG REQUIRED)` and link `MbedTLS::mbedtls` / `MbedTLS::mbedx509` / `MbedTLS::mbedcrypto`.
  - Keep `FetchContent` as the zero-setup fallback for standalone builds.

### 2.2 Exported TLS Backend CMake Targets

- **Current Limitation (`v0.2.1`):** Only core libraries and header-only TLS interfaces (`charon::tls`, `charon::tls_tcp`) are registered in `CHARON_EXPORT_TARGETS` and exported in `charonTargets.cmake`. `charon::tls_mbedtls` and `charon::tls_wolfssl` are build-tree-only static libraries.
- **Proposed `v0.3.0` Design:**
  - Install headers from `src/tls/backends/mbedtls/include/` and `src/tls/backends/wolfssl/include/` when the corresponding backend is enabled.
  - Export `charon::tls_mbedtls` (and `charon::tls_wolfssl`) in `charonTargets.cmake` when consuming an installed/exported Mbed TLS package, with `find_dependency(MbedTLS CONFIG)` emitted in `charonConfig.cmake.in`.
  - Add an installed-package consumer test verifying `find_package(charon REQUIRED)` with `charon::tls_mbedtls` linked against a single shared Mbed TLS installation.

### 2.3 Cryptographic Configuration Compatibility Checks

- **Current Limitation (`v0.2.1`):** When an external `CHARON_MBEDTLS_SOURCE_DIR` or shared Mbed TLS target is supplied, Charon does not enforce a minimum Mbed TLS version or validate that the active `mbedtls_config.h` / `MBEDTLS_USER_CONFIG_FILE` enables the cryptographic primitives required by `mbedtls_session` (and co-resident libraries like Aegis).
- **Proposed `v0.3.0` Design:**
  - **Configure-time version floor:** Parse `MBEDTLS_VERSION_STRING` / `MbedTLS_VERSION` and reject known-vulnerable releases below `CHARON_MIN_MBEDTLS_VERSION` (default `3.6.8`).
  - **Compile-time capability assertions (`static_assert` / `#error`):** Verify required macros in `mbedtls_session.cpp` (`MBEDTLS_SSL_TLS_C`, `MBEDTLS_SSL_PROTO_TLS1_3` or `MBEDTLS_SSL_PROTO_TLS1_2`, `MBEDTLS_X509_CRT_PARSE_C`, `MBEDTLS_CTR_DRBG_C`, `MBEDTLS_PSA_CRYPTO_C`).
  - **Configuration fingerprint contract:** Export `CHARON_MBEDTLS_VERSION` and `CHARON_MBEDTLS_CONFIG_FINGERPRINT` in `charonConfig.cmake` so multi-library superbuilds (e.g., Charon + Aegis) can assert ABI/config compatibility across a single shared Mbed TLS build.

### 2.4 Opaque PSA Key Support

- **Current Limitation (`v0.2.1`):** `tls_credentials` only accepts in-memory PEM private keys (`std::string_view own_key_pem`), which must be copied into RAM and parsed via `mbedtls_pk_parse_key()`. Hardware-backed keys (TPM, Secure Element, TrustZone-M PSA Crypto service, or Aegis-managed PSA key slots) cannot be used without exporting raw key material.
- **Proposed `v0.3.0` Design:**
  - Extend `mbedtls_session` (or a dedicated `set_opaque_key(mbedtls_svc_key_id_t key_id)` / `tls_credentials` extension) to wrap an existing PSA key handle via `mbedtls_pk_setup_opaque(&m_own_key, key_id)`.
  - Ensure `mbedtls_pk_free()` releases only the PK wrapper without destroying caller-owned persistent PSA keys.
  - Enable zero-export mutual TLS (mTLS) client/server authentication with hardware-protected private keys.

### 2.5 Injected Trusted-Time and Certificate Verification Policy

- **Current Limitation (`v0.2.1`):**
  - Bare-metal targets undefine `MBEDTLS_HAVE_TIME_DATE`, bypassing X.509 certificate expiration (`notBefore` / `notAfter`) validation.
  - `mbedtls_session` does not expose custom X.509 security profiles (`mbedtls_x509_crt_profile`), CRL chains, pinning/custom verify callbacks, or minimum TLS protocol version selection (e.g., TLS 1.3-only mode).
- **Proposed `v0.3.0` Design:**
  - Define a `noexcept` `wall_clock_source` / trusted-time provider interface (bridging `charon::sntp` or platform RTC) wired to `MBEDTLS_PLATFORM_TIME_ALT` / `mbedtls_platform_set_time()`.
  - Add an opt-in `tls_verify_policy` struct supporting:
    - Minimum TLS version (e.g., TLS 1.3-only vs TLS 1.2+1.3).
    - Custom X.509 certificate profile (disallowing weak curves/hashes).
    - Optional CRL PEM chain and optional user verification callback (for certificate/SPKI pinning and structured verification failure diagnostics).

### 2.6 Complete Removal of Deprecated In-Tree wolfSSL Backend (`v0.3.0`)

- **Background (`v0.2.1`):** The in-tree wolfSSL `v5.7.6-stable` backend is gated fail-closed (`CHARON_ALLOW_VULNERABLE_WOLFSSL=ON`) and deprecated in `v0.2.1` due to unpatched upstream CVEs and `GPL-3.0-only OR Commercial` licensing mismatch with Charon's permissive `MIT` + `Apache-2.0` ecosystem.
- **Planned `v0.3.0` Scope:**
  - Remove `src/tls/backends/wolfssl/`, `test_tls_wolfssl.cpp`, `test_tls_interop.cpp`, and wolfSSL branches in `netlab/` and `benchmarks/bench_tls.cpp` (preserving historical `v0.2.0` evidence and third-party attribution).
  - Retain a one-release CMake `FATAL_ERROR` migration guard if a downstream script passes `-DCHARON_ENABLE_WOLFSSL=ON`.
  - Add an **installed-package external adapter consumer test** (`find_package(charon REQUIRED)` linking exported `charon::tls` and `charon::tls_tcp` with an out-of-tree custom `charon::tls::tls_session` implementation) to continuously prove backend-independent extensibility.
  - Maintain bidirectional OpenSSL 3.x ↔ Charon `mbedtls_session` interoperability in NetLab M3 as the independent cross-implementation TLS gate.

---

## 3. Separate Qualification Milestone & Release: Mbed TLS 4.x / TF-PSA-Crypto LTS Migration

> **Milestone Isolation:** Migration to Mbed TLS 4.x / TF-PSA-Crypto LTS is intentionally **not bundled** with `v0.3.0` wolfSSL removal and CMake target export changes. It will execute as a dedicated subsequent release (e.g., `v0.4.0`) with its own full host, sanitizer, NetLab, Aegis shared-crypto, and physical board (NUCLEO-F746ZG + PYNQ-Z2) qualification cycle ahead of the **March 2027** Mbed TLS 3.6 LTS End-of-Life.

- **Migration Scope (Dedicated Post-`v0.3.0` Release):**
  - Migrate RNG seeding from legacy `mbedtls_entropy_context` + `mbedtls_ctr_drbg_context` to PSA Crypto (`psa_crypto_init()` + `mbedtls_psa_get_random`) for Mbed TLS 4.x + TF-PSA-Crypto 1.x LTS compatibility.
  - Support `tfpsacrypto`, `mbedx509`, and `mbedtls` targets across both build-tree and externally supplied `find_package` consumption.
  - Re-profile flash, RAM, stack depth, and handshake latency on STM32F746ZG and PYNQ-Z2, coordinating the LTS cutover with Aegis so the ecosystem maintains a single shared cryptographic implementation without introducing a mandatory dependency between Charon and Aegis.
