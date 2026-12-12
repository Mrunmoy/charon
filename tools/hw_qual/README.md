# Charon Physical Ethernet Qualification Harness (`tools/hw_qual/`)

Self-contained Python 3 host infrastructure for independent physical Ethernet qualification, performance benchmarking, and 8-hour endurance testing of Charon embedded targets.

## Components

| File | Purpose |
| :--- | :--- |
| `gen_certs.py` & `certs/` | Deterministic ECDSA P-256 test PKI (CA + host server + device server PEMs + `hw_qual_test_certs.hpp`) |
| `host_services.py` | Controlled host endpoints on unprivileged ports: UDP DNS (`:5353`), HTTP (`:8088`), HTTPS TLS 1.2/1.3 (`:8443`) |
| `tcp_wire_tests.py` | Targeted raw-socket wire verifiers (unicast IPv6 RA SLAAC, TCP OOO, RTO retransmission, Zero-Window) via Docker `NET_RAW` |
| `run_qualification.py` | Full physical qualification suite outputting `qualification_report.json` + `qualification_summary.md` |
| `run_benchmarks.py` | Throughput, observed RTT distributions (not formal WCET), and board telemetry suite outputting `benchmark_report.json` + `.md` |
| `run_endurance.py` | Concurrent 8-hour (or configurable) mixed-traffic endurance orchestrator with 15-min checkpoints and UART capture |
| `test_hw_qual.py` | Localhost unit & integration self-test suite |

## Safety Guarantees

- Uses only unprivileged ports (`>= 1024`) on the host wired interface (`enp0s31f6`, `192.168.8.243`).
- Wire-level tests transmit **zero** broadcast or multicast frames; all Ethernet frames are unicast to the target board's MAC, and the virtual peer IP (`192.168.8.249`) answers ARP **only** for the target board's IPv4 address.
- Never probes unrelated devices on `192.168.8.0/24`.

## Quick Usage

```bash
# 1. Self-test host infrastructure (no hardware required)
python3 -m unittest tools/hw_qual/test_hw_qual.py -v

# 2. Run full physical qualification against a target board
python3 tools/hw_qual/run_qualification.py \
  --board stm32f746g-disco --ip4 <board-ip> --iface enp0s31f6 --out qual_stm32

# 3. Run performance & resource benchmarks
python3 tools/hw_qual/run_benchmarks.py \
  --board stm32f746g-disco --ip4 <board-ip> --iface enp0s31f6 --out bench_stm32

# 4. Run 60s smoke endurance test (then 28800 for 8-hour campaign)
python3 tools/hw_qual/run_endurance.py \
  --board stm32f746g-disco --ip4 <board-ip> --iface enp0s31f6 \
  --duration-seconds 60 --checkpoint-interval 20 --out endurance_smoke
```
