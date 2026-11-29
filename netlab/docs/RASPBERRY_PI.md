# Charon NetLab on Raspberry Pi (ARM64 Linux)

Charon NetLab runs natively on 64-bit Raspberry Pi OS / Ubuntu Server (`aarch64`), enabling dedicated low-power 24/7 continuous soak testing on real ARM64 hardware without touching physical Ethernet or Wi-Fi interfaces.

## 1. Kernel & Package Prerequisites

Install the build toolchain and independent network peer packages:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential cmake ninja-build git python3 \
  iproute2 iputils-ping dnsmasq mosquitto nginx-light \
  openssl avahi-daemon avahi-utils chrony radvd tcpdump tshark
```

Verify required kernel modules are available:

```bash
ls -l /dev/net/tun
unshare -Unr ip link show lo
sudo modprobe sch_netem bridge tun
```

> **Note:** On kernels where unprivileged user namespaces are restricted, run NetLab inside Docker (`--network=none --cap-add=NET_ADMIN --cap-add=NET_RAW --device=/dev/net/tun`) instead of host `unshare -Unr`.

## 2. Native Build on Raspberry Pi (Recommended)

```bash
cmake --preset netlab-release
cmake --build --preset netlab-release --target charon_device lwip_device -j"$(nproc)"
```

## 3. Cross-Compiling from x86_64 Linux (Optional)

```bash
sudo apt-get install -y g++-aarch64-linux-gnu gcc-aarch64-linux-gnu
cmake -S . -B build/rpi-arm64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/aarch64-linux-gnu.cmake \
  -DCMAKE_BUILD_TYPE=Release \
  -DCHARON_BUILD_TESTS=OFF \
  -DCHARON_BUILD_EXAMPLES=OFF \
  -DCHARON_BUILD_BENCHMARKS=OFF \
  -DCHARON_BUILD_NETLAB=ON \
  -DCHARON_ENABLE_LINUX_ADAPTER=ON \
  -DCHARON_NETLAB_ENABLE_LWIP=ON
cmake --build build/rpi-arm64 --target charon_device lwip_device -j
```

## 4. Device Population Sizing Guide

Based on measured `charon_device` RSS (`~3.7–4.3 MiB` per device) plus `~21 MiB` host harness overhead:

| Hardware | RAM | Recommended Scale (`--suite scale`) | Recommended 24h Soak (`--suite soak`) | Estimated Total RSS |
|---|---:|---:|---:|---:|
| Raspberry Pi 4 | 2 GiB | 50–100 devices | 20–50 devices | ~200–420 MiB |
| Raspberry Pi 4 | 4 GiB | 100–200 devices | 50–100 devices | ~420–850 MiB |
| Raspberry Pi 5 | 8 GiB | 200–500 devices | 100–200 devices | ~0.8–2.1 GiB |

> Single-bridge topologies are bounded at `1023` TAP ports by Linux `BR_MAX_PORTS` (`1024`).

## 5. Running Dedicated 24h Soak & Generating Reports

```bash
# Full M1 + M2 + M3 + M5 (20 devices) validation + HTML report
python3 netlab/run.py --suite all \
  --device-bin build/netlab-release/netlab/charon_device \
  --artifacts-dir build/rpi-artifacts

# Head-to-head Charon vs lwIP 2.2.0 comparison
python3 netlab/run.py --suite compare \
  --device-bin build/netlab-release/netlab/charon_device \
  --lwip-bin build/netlab-release/netlab/lwip_device \
  --artifacts-dir build/rpi-artifacts

# 24-hour continuous soak with 50 devices + independent watchdog
python3 netlab/run.py --suite soak --devices 50 --duration 24h \
  --device-bin build/netlab-release/netlab/charon_device \
  --artifacts-dir build/rpi-soak-24h
```

Open `build/rpi-soak-24h/netlab_report.html` in any browser (zero external dependencies) to inspect KPI cards, per-suite results, RSS/throughput SVG sparklines, and the injected fault timeline.

## 6. Network Isolation Checklist

- Never attach `eth0` or `wlan0` to any NetLab bridge.
- All NetLab harnesses run inside an isolated network namespace (`unshare -Unr`) or a `--network=none` Docker container so laboratory DHCP, mDNS, multicast, stress traffic, and `tc netem` faults never touch the physical LAN.
