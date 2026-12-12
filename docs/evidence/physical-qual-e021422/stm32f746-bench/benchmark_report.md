# Charon Performance & Resource Benchmark — stm32f746zg

- **Timestamp (UTC)**: `2026-12-12T12:10:04Z`
- **Git Revision**: `e120f2fbbde7`
- **Target**: `192.168.8.112` via `enp0s31f6`

## TCP Echo Throughput

| Mode | Duration (s) | TX (Mbps) | RX (Mbps) | Bidirectional (Mbps) |
| :--- | :---: | :---: | :---: | :---: |
| Full-duplex Echo | 5.011 | 49.288 | 49.288 | 98.576 |

## UDP Echo Throughput

| Frame Size (B) | RX Throughput (Mbps) | RX PPS | TX PPS | Loss (%) | Corrupt |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 64 | 17.075 | 33350.0 | 88799.3 | 62.44 | 0 |
| 512 | 78.016 | 19046.8 | 19978.8 | 4.67 | 0 |
| 1400 | 88.181 | 7873.3 | 7873.3 | 0.0 | 0 |

## Observed RTT Latency Distributions (Observed Latency — NOT Formal WCET)

| Protocol | Samples | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| ICMPv4 Echo (64B) | 50 | 0.11 | 0.164 | 0.201 | 0.204 | 0.204 |
| UDP Echo (64B) | 50 | 0.097 | 0.107 | 0.179 | 0.207 | 0.211 |
| TCP Echo (64B) | 50 | 0.109 | 0.126 | 0.143 | 0.152 | 0.153 |

## Board Resource & Cycle Telemetry (Post-Benchmark `/status`)

| Metric | Value |
| :--- | :---: |
| `pkt_proc_cycles` | `8936` |
| `cache_maint_cycles` | `274` |
| `dma_cycles` | `1997` |
| `cpu_pct` | `78` |
| `pool_free / pool_total` | `9 / 10` |
| `stack_hwm_bytes` | `7080` |
| `heap_alloc_count` (must be 0) | `0` |
