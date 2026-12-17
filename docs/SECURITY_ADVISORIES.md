# Charon v0.2.1 Security Assessment & Mbed TLS Advisory Verification

## 1. Executive Summary

This document records the independent security assessment for the Charon `v0.2.1` maintenance release, upgrading Charon's default optional Mbed TLS dependency from **`v3.6.3`** (Charon `v0.2.0` baseline, commit `626b06e6bbb665416a256ff3efa14cbf631ef4e1`) to **`v3.6.8`** (the latest maintained release on the Mbed TLS 3.6 LTS branch).

All vulnerability findings were independently verified against authoritative upstream sources:
- Upstream ChangeLog: `https://raw.githubusercontent.com/Mbed-TLS/mbedtls/v3.6.8/ChangeLog`
- Upstream Security Advisories: `https://mbed-tls.readthedocs.io/en/latest/security-advisories/`
- Upstream Licensing & Branch Lifecycle: `https://raw.githubusercontent.com/Mbed-TLS/mbedtls/v3.6.8/LICENSE`, `https://mbed-tls.readthedocs.io/en/latest/project/`

### Key Conclusions

1. **Latest Maintained 3.6 LTS Release:** **`v3.6.8`** (published `2026-11-16`, Git commit `82e69999f91126589a28b70dd75b69fbcabe2711`). No `3.6.9+` release exists.
2. **High-Impact Vulnerabilities Directly Affecting Charon `v0.2.0`:**
   - **`CVE-2026-115490` (HIGH, fixed in `v3.6.8`):** TLS client completes a TLS 1.3 handshake without secret keying material (zero secrets) when both TLS 1.2 and TLS 1.3 are enabled (Charon's default configuration via `MBEDTLS_SSL_PRESET_DEFAULT`).
   - **`CVE-2026-49300` (HIGH, fixed in `v3.6.7`):** X.509 CA bit forgery via invalid `basicConstraints` extension during certificate chain parsing/verification.
   - **`CVE-2026-25835` (HIGH, fixed in `v3.6.6`):** PSA random generator cloning across `fork()` / VM cloning (affects hosted Linux deployments using TLS 1.3 / `psa_crypto_init()`).
   - Additional directly reachable Low/Medium findings in Charon's active paths: `CVE-2026-50581` (TLS 1.2 EMS hash error ignored), `CVE-2026-93843` (TLS 1.3 transform setup resource leak), `CVE-2026-25833` (bare-metal `x509_inet_pton_ipv6()` buffer underflow when `AF_INET6` is undefined), `CVE-2026-34871` (Linux `/dev/urandom` fallback), and local side-channel / Spectre-PHT mitigations (`CVE-2025-52496`, `CVE-2025-54764`, `CVE-2026-54435`, `CVE-2026-93833`, `CVE-2026-93835`, `CVE-2026-93842`, `CVE-2026-115493`).
3. **Not Every Mbed TLS Vulnerability Affects Charon:** Over 30 post-`v3.6.3` advisories target features or APIs that Charon's [`mbedtls_session`](../src/tls/backends/mbedtls/mbedtls_session.cpp) does **not** enable or invoke (e.g., DTLS, TLS 1.2 renegotiation with variable buffer length, session tickets/resumption, SNI virtual-host callbacks, CRLs, PKCS#7, LMS, ECJPAKE, encrypted PEM keys, X.509 writer APIs). These are explicitly distinguished in §4 below.
4. **Adapter Hardening (`v0.2.1`):** Replaced dead-store-eliminable `std::memset` / `std::array::fill` secret clearing in `mbedtls_session.cpp` with `mbedtls_platform_zeroize()`, shortened plaintext buffer lifetime by zeroizing immediately after `on_tls_data()` delivery, and added rollback/cleanup on credential-load and handshake-setup error paths.

---

## 2. Dependency Provenance & Licensing

| Attribute | Value |
| :--- | :--- |
| **Upstream Project** | Mbed TLS (Trusted Firmware) |
| **Repository** | `https://github.com/Mbed-TLS/mbedtls.git` |
| **Previous Baseline (`v0.2.0`)** | Tag `v3.6.3`, commit `22098d41c6620ce07cf8a0134d37302355e1e5ef` |
| **Updated Pin (`v0.2.1`)** | Release `Mbed TLS 3.6.8` (published `2026-11-16T17:31:58Z`) |
| **Git Tags** | `v3.6.8` (tag obj `eea50bd0fe804a43caff1ff97318331a5dad28c0`) / `mbedtls-3.6.8` (tag obj `80f401715ae67e45961973e01cc087ea3765f38b`) |
| **Pinned Source Commit** | `82e69999f91126589a28b70dd75b69fbcabe2711` |
| **Release Archive URL** | `https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2` |
| **Archive Size** | `5,558,127` bytes |
| **Archive SHA-256** | `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b` |
| **License (SPDX)** | `Apache-2.0 OR GPL-2.0-or-later` (dual-licensed; users may choose either) |
| **3.6 LTS Support Window** | Supported with bug fixes and security fixes until **March 2027** |

---

## 3. Charon's Actual Enabled Mbed TLS Configuration

Understanding reachability requires inspecting both compile-time configuration and runtime API usage in [`src/tls/CMakeLists.txt`](../src/tls/CMakeLists.txt) and [`src/tls/backends/mbedtls/mbedtls_session.cpp`](../src/tls/backends/mbedtls/mbedtls_session.cpp):

- **Hosted / Default Builds (`CHARON_ENABLE_MBEDTLS=ON`):** Compile Mbed TLS with its default `mbedtls_config.h` (no custom `MBEDTLS_USER_CONFIG_FILE`). Both TLS 1.2 (`MBEDTLS_SSL_PROTO_TLS1_2`) and TLS 1.3 (`MBEDTLS_SSL_PROTO_TLS1_3`), X.509 certificate parsing (`MBEDTLS_X509_CRT_PARSE_C`), PEM parsing (`MBEDTLS_PEM_PARSE_C`), and PSA Crypto (`MBEDTLS_PSA_CRYPTO_C`) are enabled.
- **Bare-Metal `hw_qual` Overlays** ([`hw_qual/stm32f746/mbedtls_user_config.h`](../hw_qual/stm32f746/mbedtls_user_config.h), [`hw_qual/pynq_z2/pynq_mbedtls_config.h`](../hw_qual/pynq_z2/pynq_mbedtls_config.h)): Enable static buffer allocation (`MBEDTLS_MEMORY_BUFFER_ALLOC_C`) and hardware TRNG (`MBEDTLS_ENTROPY_HARDWARE_ALT`), and disable OS/FS/NET/time/PSA storage (`MBEDTLS_FS_IO`, `MBEDTLS_NET_C`, `MBEDTLS_TIMING_C`, `MBEDTLS_HAVE_TIME`, `MBEDTLS_HAVE_TIME_DATE`, `MBEDTLS_PSA_ITS_FILE_C`, `MBEDTLS_PSA_CRYPTO_STORAGE_C`). All TLS 1.2/1.3 and X.509 verification modules remain enabled.
- **Runtime API Usage (`mbedtls_session.cpp`):**
  - Uses `MBEDTLS_SSL_TRANSPORT_STREAM` and `MBEDTLS_SSL_PRESET_DEFAULT` (both client and server roles).
  - Calls `psa_crypto_init()`, `mbedtls_ctr_drbg_seed()`, `mbedtls_x509_crt_parse()`, `mbedtls_pk_parse_key(..., pwd=nullptr, pwdlen=0, ...)`, `mbedtls_ssl_conf_authmode()`, `mbedtls_ssl_conf_ca_chain(..., crl=nullptr)`, `mbedtls_ssl_conf_own_cert()`, `mbedtls_ssl_set_hostname()`, `mbedtls_ssl_handshake()`, `mbedtls_ssl_read()`, `mbedtls_ssl_write()`, `mbedtls_ssl_close_notify()`.
  - Does **not** use DTLS, renegotiation, variable buffer length, MFL, session tickets/resumption, SNI server callbacks, CRLs, early data (0-RTT), PSK/ECJPAKE, PKCS#7, LMS, encrypted PEM keys, or X.509 writer APIs.

---

## 4. Upstream Vulnerability & Charon Reachability Matrix (v3.6.3 → v3.6.8)

Note on upstream releases: `v3.6.3.1` (2025-05-13) contained **0 security fixes** (packaging-only removal of `.gitmodules`). Two 2026 advisories (`CVE-2026-54434` Everest and `CVE-2026-90471` TLS 1.2 curve policy bypass) affect Mbed TLS 4.x only and did **not** affect `v3.6.3`.

### 4.1 Directly or Conditionally Reachable in Charon's Configuration

| CVE / Advisory | Severity | Fixed In | Summary | Reachability in Charon `v0.2.0` (`v3.6.3`) |
| :--- | :--- | :--- | :--- | :--- |
| **`CVE-2026-115490`** ([2026-11-tls-version-confusion](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-11-tls-version-confusion/)) | **HIGH** | `3.6.8` | TLS client completes TLS 1.3 handshake without secret keying material | **Directly reachable.** `mbedtls_session` client permits both TLS 1.2 and TLS 1.3 with ephemeral KX via `MBEDTLS_SSL_PRESET_DEFAULT`. |
| **`CVE-2026-49300`** ([2026-07-x509-ca-bit-forgery-invalid-basicconstraints](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-07-x509-ca-bit-forgery-invalid-basicconstraints/)) | **HIGH** | `3.6.7` | X.509 CA bit forgery via invalid `basicConstraints` extension | **Directly reachable.** `MBEDTLS_X509_CRT_PARSE_C` is active for all verified TLS handshakes. |
| **`CVE-2026-25835`** ([2026-03-rng-cloning](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-03-rng-cloning/)) | **HIGH** | `3.6.6` | PSA RNG state cloning across `fork()` / VM snapshot resume | **Reachable on hosted Linux** if a process calls `fork()` after `psa_crypto_init()` / TLS 1.3 session setup. |
| **`CVE-2026-50581`** ([2026-07-extended-master-secret-calculation-failure-ignored](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-07-extended-master-secret-calculation-failure-ignored/)) | LOW | `3.6.7` | TLS 1.2 Extended Master Secret hash failure ignored (stack overread / zero EMS) | **Directly reachable** on TLS 1.2 handshakes under heap/static-arena exhaustion or hash driver fault. |
| **`CVE-2026-93843`** ([2026-11-tls13-transform-resource-leak](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-11-tls13-transform-resource-leak/)) | LOW | `3.6.8` | TLS 1.3 transform setup resource leak on allocation/crypto error | **Directly reachable** on TLS 1.3 handshakes under bare-metal `MBEDTLS_MEMORY_BUFFER_ALLOC_C` exhaustion. |
| **`CVE-2026-25833`** ([2026-03-inet-pton](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-03-inet-pton/)) | LOW | `3.6.6` | Buffer underflow in fallback `x509_inet_pton_ipv6()` | **Directly reachable on bare-metal** (`arm-none-eabi`, where `AF_INET6` is undefined) when parsing IPv6 addresses in X.509 SANs. |
| **`CVE-2026-34871`** ([2026-03-dev-random](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-03-dev-random/)) | LOW | `3.6.6` | Linux entropy fallback to `/dev/urandom` if `getrandom()` fails | **Conditionally reachable on Linux** early-boot / sandboxed environments (bare-metal uses `MBEDTLS_ENTROPY_HARDWARE_ALT`). |
| **`CVE-2025-52496`** ([2025-06-1](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2025-06-1/)) | MEDIUM | `3.6.4` | Race condition in x86/amd64 AESNI support detection | **Conditionally reachable** on multithreaded x86_64 host builds with local timing attacker. |
| **`CVE-2025-54764`** ([2025-10-ssbleed-mstep](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2025-10-ssbleed-mstep/)) | MEDIUM | `3.6.5` | Local timing side-channel in RSA keygen/operations | **Conditionally reachable** under local/enclave attacker if RSA certificates/keys are used. |
| **`CVE-2026-54435`** ([2026-07-ecc-optimized-modp-side-channel](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-07-ecc-optimized-modp-side-channel/)) | MEDIUM | `3.6.7` | Local side-channel leak in ECC optimized `modp` (`MBEDTLS_ECP_NIST_OPTIM`) | **Conditionally reachable** under privileged local attacker on NIST P-256 ECDSA/ECDH. |
| **`CVE-2026-93833`**, **`CVE-2026-93835`**, **`CVE-2026-93842`**, **`CVE-2026-115493`** ([2026-11 Spectre-PHT advisories](https://mbed-tls.readthedocs.io/en/latest/security-advisories/)) | LOW–MED | `3.6.8` | Spectre-PHT side channels in cipher/CCM, ECDSA, PSA ECC, hardware AES/GCM | **Conditionally reachable** on speculative-execution CPUs (x86_64, Cortex-A9) under local attacker; not applicable to in-order Cortex-M7. |

### 4.2 Not Reachable in Charon's Current `mbedtls_session` Adapter (Resolved by `v3.6.8` Upgrade)

Even though Charon's `mbedtls_session` does not invoke these paths, upgrading to `v3.6.8` eliminates latent exposure for downstream applications or co-resident libraries (e.g., Aegis) sharing the same Mbed TLS build:

| Category | CVEs / Advisories | Fixed In | Why Not Reachable in Charon `mbedtls_session` |
| :--- | :--- | :--- | :--- |
| **Session Tickets, Resumption & SNI Callbacks** | `CVE-2026-34873` (HIGH), `CVE-2026-93831` (HIGH), `CVE-2026-93776` (HIGH), `CVE-2026-116375` (HIGH), `CVE-2026-50586` (LOW), `CVE-2026-50640` (LOW), `CVE-2026-73064` (LOW), `CVE-2026-115491` (LOW) | `3.6.6`–`3.6.8` | Charon does not register session ticket callbacks, session caches, or server SNI callbacks (`mbedtls_ssl_conf_sni`). |
| **TLS 1.2 Renegotiation + VBL / MFL** | `CVE-2026-93844` (HIGH), `CVE-2026-115488` (HIGH) | `3.6.8` | `MBEDTLS_SSL_VARIABLE_BUFFER_LENGTH` is off by default; runtime renegotiation and MFL are never enabled. |
| **DTLS & DTLS-SRTP** | `CVE-2026-50713` (HIGH), `CVE-2026-50585` (MEDIUM) | `3.6.7` | Charon uses `MBEDTLS_SSL_TRANSPORT_STREAM` only and uses `free`+`init` instead of `mbedtls_ssl_session_reset()`. |
| **TLS 1.3 Early Data (0-RTT)** | `CVE-2026-73096` (MEDIUM) | `3.6.7` | `MBEDTLS_SSL_EARLY_DATA` is off by default and unused. |
| **TLS 1.2 PSK / ECJPAKE / Tiny Content Len** | `CVE-2026-50580` (HIGH), `CVE-2026-90469` (HIGH), `CVE-2026-50588` (LOW), ChangeLog-only ECDHE CKE / ECJPAKE OOB reads | `3.6.7`–`3.6.8` | PSK and ECJPAKE are disabled/unused; `MBEDTLS_SSL_IN_CONTENT_LEN` is 8192–16384 B. |
| **Custom `sig_algs` / `groups` Policy APIs** | `CVE-2026-25834` (LOW), `CVE-2026-25832` (LOW), `CVE-2026-54441` (LOW), `CVE-2026-93777` (LOW) | `3.6.6`–`3.6.8` | Charon does not call `mbedtls_ssl_conf_sig_algs()` or `mbedtls_ssl_conf_groups()`. |
| **X.509 CRL, DN Writer, `dn_gets`, URI SAN** | `CVE-2025-47917` (HIGH), `CVE-2025-48965` (MEDIUM), `CVE-2026-34874` (HIGH), `CVE-2026-90475` (HIGH), `CVE-2026-115489` (HIGH), `CVE-2026-90470` (MEDIUM), `CVE-2026-116462` (MEDIUM, doc) | `3.6.4`–`3.6.8` | Charon passes `crl=nullptr`, verifies DNS hostnames (not URIs), and never invokes X.509 writer or `mbedtls_x509_dn_gets()` APIs. |
| **Encrypted PEM / PKCS#5 / PKCS#12** | `CVE-2025-52497` (MEDIUM), `CVE-2026-50582` (LOW) | `3.6.4`, `3.6.8` | Charon passes `pwd=nullptr, pwdlen=0` to `mbedtls_pk_parse_key()`. |
| **LMS & PKCS#7** | `CVE-2025-49600` (MEDIUM), `CVE-2025-49601` (MEDIUM), `CVE-2026-50579` (HIGH), PKCS7 weak hash (LOW, no CVE) | `3.6.4`, `3.6.7` | `MBEDTLS_LMS_C` is off by default; PKCS#7 APIs are unused. |
| **Direct Crypto / PSA / Serialization APIs** | `CVE-2025-49087`, `CVE-2025-59438`, `CVE-2026-34872`, `CVE-2026-34875` (HIGH), `CVE-2026-34876` (HIGH), `CVE-2026-34877`, `CVE-2026-35336`, `CVE-2026-50583`, `CVE-2026-50584`, `CVE-2026-50587`, `CVE-2026-93845` | `3.6.4`–`3.6.8` | Direct legacy/PSA APIs, multipart CCM, FFDH export, serialization, and `p256-m` are not invoked by `mbedtls_session`. |

---

## 5. Remaining Security Limitations

1. **Mbed TLS 3.6 LTS End-of-Life (March 2027):** Upstream security maintenance for Mbed TLS 3.6 concludes in March 2027. Migration to Mbed TLS 4.x / TF-PSA-Crypto LTS is tracked for `v0.3.0` (see [`V0_3_0_TLS_INTEGRATION_PROPOSAL.md`](V0_3_0_TLS_INTEGRATION_PROPOSAL.md)).
2. **Bare-Metal Certificate Validity Time (`MBEDTLS_HAVE_TIME_DATE`):** Bare-metal `hw_qual` overlays undefine `MBEDTLS_HAVE_TIME_DATE` because bare-metal targets lack a POSIX wall clock. Consequently, certificate `notBefore` / `notAfter` expiration checks are not enforced on bare-metal unless an integrator supplies a trusted time source (SNTP/RTC). Injected trusted-time policy is planned for `v0.3.0`.
3. **In-Memory PEM Private Keys:** `mbedtls_session::set_credentials()` currently accepts plaintext PEM private keys rather than opaque PSA key handles (`psa_key_id_t`). Opaque PSA key support is planned for `v0.3.0`.
4. **No Revocation Checking (CRL/OCSP):** `mbedtls_ssl_conf_ca_chain()` is called with `ca_crl = nullptr`.
5. **Compiler / Flash Side-Channel Advisories (`CVE-2025-66442`, `CVE-2026-115492`):** All-version compiler/hardware advisories require integrator build discipline (avoiding Clang 18 `select-optimize` on affected targets per upstream `SECURITY.md`, and keeping `MBEDTLS_AES_ROM_TABLES` disabled when executing from flash).
6. **Optional wolfSSL Backend (`v5.7.6-stable`):** Opt-in (`CHARON_ENABLE_WOLFSSL=OFF` by default); see §7 below for independent upstream advisory assessment and recommended maintenance action.
7. **Physical Hardware Requalification Pending:** STM32F746ZG and PYNQ-Z2 firmware images have been cross-compiled against Mbed TLS `v3.6.8`, but on-hardware execution awaits exclusive physical board ownership.

---

## 6. Supported Mbed TLS Configuration Boundaries & Override Enforcement

[`src/tls/CMakeLists.txt`](../src/tls/CMakeLists.txt) enforces configure-time version validation (`_charon_verify_mbedtls_version`) on **both** the default SHA-256-verified `FetchContent` archive and externally supplied `CHARON_MBEDTLS_SOURCE_DIR` trees:

- **Supported Version Range (`v0.2.1`):** `3.6.8 <= MBEDTLS_VERSION_STRING < 4.0.0` (Mbed TLS 3.6 LTS branch).
- **Minimum Security Floor Rejection:** Any source tree below `3.6.8` (e.g., `v3.6.3`) is rejected at CMake configure time with `FATAL_ERROR` so downstream overrides cannot silently re-introduce `CVE-2026-115490` / `CVE-2026-49300`.
- **Major-Version Upper Bound:** Mbed TLS `>= 4.0.0` is rejected with `FATAL_ERROR` because the `4.x` / TF-PSA-Crypto API split is out of scope for `v0.2.x` (tracked in [`V0_3_0_TLS_INTEGRATION_PROPOSAL.md`](V0_3_0_TLS_INTEGRATION_PROPOSAL.md)).
- **Plaintext Callback Ownership & Reentrancy Contract:** [`tls_observer::on_tls_data()`](../src/tls/include/charon/tls/tls_session.hpp) delivers a transient, non-owning span valid only during the callback; `mbedtls_session` immediately clears the backing buffer with `mbedtls_platform_zeroize()` upon return. Observers may call `write_plaintext()`, `close_notify()`, or `reset()` inside callbacks, while reentrant calls to `feed_ciphertext()`, `service()`, or `start_handshake()` are rejected with `core::error::invalid_state`.

---

## 7. Independent Assessment: Optional wolfSSL Backend (`v5.7.6-stable`)

Charon provides an optional, off-by-default wolfSSL backend (`CHARON_ENABLE_WOLFSSL=OFF`, pinned to `v5.7.6-stable`, released `2024-12-31`, dual-licensed `GPL-3.0-only OR Commercial` with narrow GPLv2 exceptions). Independent verification against `https://www.wolfssl.com/docs/security-vulnerabilities/`, `https://github.com/wolfSSL/wolfssl/releases`, and wolfSSL CNA CVE records up through latest stable **`v5.9.4-stable`** (`2026-09-25`) identified **85 CVEs** affecting `v5.7.6`, of which **15 are directly reachable** and **3 conditionally reachable** in Charon's enabled CMake configuration (`WOLFSSL_TLS13="yes"`, default TLS 1.2+1.3, ECC/RSA/DH/ASN.1, SNI; DTLS, PSK, OCSP/CRL, PKCS#7, `OPENSSL_EXTRA`, EdDSA, and ML-KEM/ML-DSA off by default):

| Severity | Reachable CVEs in Charon's `v5.7.6` Build | Fixed In | Summary |
| :--- | :--- | :--- | :--- |
| **Critical (Mitigated/Cond.)** | `CVE-2026-5194` (CVSS 4.0: 9.3) | `5.9.1` | Missing `SigOidMatchesKeyOid` & `WC_MIN_DIGEST_SIZE` checks in `asn.c`/`ecc.c` (primary EdDSA/ML-DSA cross-alg vector disabled in Charon CMake, but guards remain absent in `v5.7.6`). |
| **High** | `CVE-2026-5263` (CVSS 4.0: 7.0) | `5.9.1` | URI `NameConstraints` from intermediate CAs parsed but not enforced. |
| **Medium** | `CVE-2026-89133`, `CVE-2026-6731`, `CVE-2026-10592`, `CVE-2026-7532`, `CVE-2025-11936` | `5.8.4`–`5.9.4` | X.509 `NameConstraints` bypasses (unconstrained intermediate, Subject CN, wildcard DNS SAN, IP constraints when `WOLFSSL_IP_ALT_NAME` undefined) and TLS 1.3 server memory-leak DoS via duplicate `KeyShareEntry`. |
| **Low** | `CVE-2026-5187`, `CVE-2026-6412`, `CVE-2026-15442`, `CVE-2026-6092`, `CVE-2025-11934`, `CVE-2025-12889`, `CVE-2026-3230`, `CVE-2026-2645` | `5.8.4`–`5.9.4` | Heap OOB write in `DecodeObjectId` (>32-arc OID), SHA-1/MD5 cert acceptance, shutdown UAF sequence, TLS 1.2 EtM resumption fallback, TLS 1.2/1.3 sigalg/HRR/mTLS state-machine flaws. |
| **Conditionally Reachable** | `CVE-2026-93304` (Med), `CVE-2026-11703` (Med), `CVE-2025-13912` (Low) | `5.8.4`–`5.9.4` | Out-of-order CCS (if `wolfSSL_inject`/read-ahead used), stateful session-ID resumption SNI/ALPN binding, Clang AArch64/RISC-V constant-time codegen. |

**Deprecation Gate & Maintenance Action (`v0.2.1` → `v0.3.0`):**
- **Fail-Closed Deprecation Gate (`v0.2.1`):** `CHARON_ENABLE_WOLFSSL` is `OFF` in all default presets and CI. Enabling `-DCHARON_ENABLE_WOLFSSL=ON` fails closed at CMake configure time unless the caller explicitly sets `-DCHARON_ALLOW_VULNERABLE_WOLFSSL=ON` (emitting `DEPRECATION` diagnostics and `[[deprecated]]` warnings on `wolfssl_session`). **Deprecation is not vulnerability remediation** — `v5.7.6-stable` remains unpatched and must not be deployed on untrusted networks.
- **Scheduled Removal (`v0.3.0`):** Complete removal of the in-tree wolfSSL backend (`src/tls/backends/wolfssl/` and `CHARON_ENABLE_WOLFSSL`) is scheduled for `v0.3.0` alongside an installed-package external `tls_session` adapter consumer. Mbed TLS `4.x` / TF-PSA-Crypto migration is tracked as a **separate** qualification milestone and release.
- **Downstream Migration Guidance (Build-Tree vs. Installed-Package Targets):**
  - **Build-Tree Consumers (`add_subdirectory` / `FetchContent`):** Switch from `-DCHARON_ENABLE_WOLFSSL=ON` (`charon::tls_wolfssl`) to `-DCHARON_ENABLE_MBEDTLS=ON` (`charon::tls_mbedtls`, Mbed TLS `3.6.8+` LTS). Note that in `v0.2.1`, `charon::tls_mbedtls` (and deprecated `charon::tls_wolfssl`) are **build-tree-only** static targets and are not yet exported in `charonTargets.cmake` (exporting `charon::tls_mbedtls` is planned for `v0.3.0`).
  - **Installed-Package Consumers (`find_package(charon REQUIRED)`):** The currently exported TLS targets in `charonTargets.cmake` are the backend-independent interfaces **`charon::tls`** and **`charon::tls_tcp`**. Consumers requiring wolfSSL (e.g., under a commercial wolfSSL license or GPLv3) or another TLS engine should implement an external `charon::tls::tls_session` adapter against `charon::tls` / `charon::tls_tcp` linked to their own patched (`>= v5.9.4-stable`) and appropriately licensed library.
- **Third-Party Licensing & Attribution:** wolfSSL is dual-licensed under `GPL-3.0-only OR Commercial` (copyright wolfSSL Inc.). Historical `v0.2.0` dual-backend benchmark and qualification records in `docs/PERFORMANCE_REPORT.md` and `docs/PHYSICAL_QUALIFICATION_REPORT.md` are preserved as historical baseline evidence.

