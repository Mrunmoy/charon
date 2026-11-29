# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Multi-stage reproducible Charon NetLab container image.
# Run with minimal capabilities and zero physical network access:
#   docker run --rm --network=none \
#     --cap-add=NET_ADMIN --cap-add=NET_RAW \
#     --device=/dev/net/tun \
#     -v "$(pwd)/netlab-artifacts:/artifacts" \
#     charon-netlab --suite all --artifacts-dir /artifacts

# ── Stage 1: Build charon_device (with Mbed TLS 3.6.3 + wolfSSL 5.7.6) ───────
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        ninja-build \
        python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt CMakePresets.json ./
COPY cmake/ cmake/
COPY src/ src/
COPY netlab/ netlab/
COPY tools/ tools/

RUN cmake -S . -B /build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCHARON_BUILD_TESTS=OFF \
        -DCHARON_BUILD_EXAMPLES=OFF \
        -DCHARON_BUILD_BENCHMARKS=OFF \
        -DCHARON_BUILD_NETLAB=ON \
        -DCHARON_ENABLE_MBEDTLS=ON \
        -DCHARON_ENABLE_WOLFSSL=ON \
    && cmake --build /build --target charon_device -j \
    && python3 tools/check_no_alloc.py \
        /build/src/tls/libcharon_tls_mbedtls.a \
        /build/src/tls/libcharon_tls_wolfssl.a

# ── Stage 2: Minimal runtime with independent network peers ──────────────────
FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

# Install established independent networking implementations and packet tools.
# Exact installed package versions are recorded into /opt/charon-netlab/manifest.txt.
RUN apt-get update && apt-get install -y --no-install-recommends \
        avahi-daemon \
        avahi-utils \
        chrony \
        dnsmasq \
        iproute2 \
        iputils-ping \
        mosquitto \
        nginx-light \
        openssl \
        python3 \
        python3-scapy \
        radvd \
        tcpdump \
        tshark \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/charon-netlab/bin /artifacts \
    && dpkg-query -W -f='${Package}=${Version}\n' \
        avahi-daemon chrony dnsmasq iproute2 iputils-ping mosquitto \
        nginx-light openssl python3 python3-scapy radvd tcpdump tshark \
        > /opt/charon-netlab/manifest.txt

COPY --from=builder /build/netlab/charon_device /opt/charon-netlab/bin/charon_device
COPY netlab/ /opt/charon-netlab/netlab/

WORKDIR /opt/charon-netlab
ENV CHARON_NETLAB_IN_DOCKER=1

ENTRYPOINT ["python3", "/opt/charon-netlab/netlab/run.py", "--no-unshare", "--device-bin", "/opt/charon-netlab/bin/charon_device"]
CMD ["--suite", "all", "--artifacts-dir", "/artifacts"]
