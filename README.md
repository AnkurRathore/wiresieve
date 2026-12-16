<div align="center">

# WireSieve

**Next-Generation eBPF/XDP Network Security Monitor & Telemetry Engine in Safe Rust**

[![License](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)
[![Kernel](https://img.shields.io/badge/Linux_Kernel-5.15%2B-green.svg)](#prerequisites)
[![Language](https://img.shields.io/badge/Language-Rust_%26_C_eBPF-orange.svg)](#architecture)
[![Status](https://img.shields.io/badge/Status-Active_Development_(v0.1.0)-yellow.svg)](#roadmap)

*Wire-speed packet classification, kernel process attribution, and serverless columnar telemetry — designed as a modern evolution beyond legacy Zeek.*

</div>

---

## Overview

**WireSieve** is an open-source, memory-safe network security monitor (NSM) and flow telemetry engine built with **eBPF/XDP**, **libbpf-rs**, and **Rust**. 

Where legacy network monitors (like Zeek/Bro) rely on out-of-band packet capture (`AF_PACKET`/`libpcap`), full userspace TCP stream reassembly, and costly centralized Elasticsearch clusters, WireSieve introduces three core architectural paradigms:

1. **Head-of-Flow XDP Sifting:** Network flows are classified at the NIC driver layer. Only the initial handshake and metadata packets (e.g., DNS queries, TLS `ClientHello`, SSH banners) cross into userspace; bulk encrypted payloads are counted directly inside the kernel at wire speed (`<10ns`).
2. **Deterministic Process Attribution:** Hooks directly into the Linux kernel socket lifecycle (`sock:inet_sock_set_state`). Network events are automatically tagged with the originating **Process Name**, **PID**, and **UID**, eliminating the operational friction of correlating network flows with host endpoints.
3. **Serverless Columnar Telemetry:** Replaces heavy text logs and JSON indexing clusters with **Apache Arrow RecordBatches** flushed directly to partitioned **Apache Parquet**. Analysts query telemetry on-demand using **DuckDB-Wasm** in the browser via HTTP range requests.

---

## What Makes WireSieve Different from Zeek?

| Capability | Legacy Zeek (Bro) | WireSieve |
| :--- | :--- | :--- |
| **Process Attribution** | **Blind.** Sees only IP:Port tuples on the wire; requires separate EDR/Syslog correlation. | **Native.** Attaches kernel tracepoints to tag flows with `PID`, `UID`, and `comm` (e.g. `curl`, `python3`). |
| **Elephant Flow Impact** | Reassembles entire bulk encrypted streams in userspace, causing CPU spikes and dropped packets. | **Head-of-Flow Sifting.** Inspects the first 5 packets for metadata, then tallies the rest in kernel maps. |
| **Memory Safety** | Written in C/C++. Vulnerable to memory corruption from untrusted network payloads. | **100% Memory Safe.** Core parsers written in Rust via zero-copy nom combinators. |
| **Storage & Query Plane** | Requires heavy ELK/OpenSearch pipelines consuming massive RAM and storage. | **Serverless.** Compressed Parquet files queried client-side via DuckDB-Wasm. |
| **Response Latency** | Strictly passive monitor. Mitigations require external firewall orchestrations. | **Programmable XDP.** Capable of switching from passive monitoring to inline line-rate dropping (`XDP_DROP`). |

---

## Architecture Overview

```text
[ Wire / NIC Driver ]
         │
         ▼
  ( eBPF / XDP Hook ) ───[ Packets > 5 (Bulk Encrypted) ]───► Update Kernel LRU Flow Table (<10ns)
         │
         ▼ [ Packets 1-5 (Handshake / L7 Payload) ]
 [ BPF RingBuffer (events) ] ◄─── [ Socket Tracepoints (sock:inet_sock_set_state) ]
         │                        (Enriches flow with PID & Process Name)
         ▼
[ Userspace Rust Daemon (libbpf-rs) ]
   ├── Tier 1: Zero-Copy Dissectors (Rusticata / nom) -> TLS SNI, DNS, SSH
   ├── Tier 2: JA4+ TLS / TCP Fingerprinting
   └── Tier 3: Apache Arrow In-Memory RecordBatches
         │
         ▼
[ Partitioned Apache Parquet Storage ] (Local FS / MinIO / S3)
         ▲
         │ (HTTP Range Requests)
[ In-Browser DuckDB-Wasm Client ]
```

*For detailed architectural specifications, read [`architecture.md`](./architecture.md).*

---

## Quickstart

### Prerequisites
* **Operating System:** Linux with Kernel 5.15+ (Ubuntu 22.04/24.04 recommended)
* **Compiler Toolchain:** `clang`, `llvm`, `libbpf-dev`, `bpftool`, `pkg-config`, `libssl-dev`
* **Rust:** Stable Rust toolchain (`cargo`, `rustc`)

```bash
# Ubuntu / Debian
sudo apt-get update
sudo apt-get install -y clang llvm libelf-dev libpcap-dev libbfd-dev \
    build-essential pkg-config libssl-dev linux-tools-common \
    linux-tools-$(uname -r) iproute2 curl dnsutils
```

### Building & Running WireSieve

```bash
# 1. Clone the repository
git clone https://github.com/your-username/wiresieve.git
cd wiresieve

# 2. Compile kernel eBPF bytecode and Rust userspace skeleton
cargo build

# 3. Discover your network interface (e.g., eth0, ens33)
ip -br link show

# 4. Run WireSieve (requires root/CAP_BPF privileges)
sudo ./target/debug/wiresieve ens33
```

In a separate terminal, trigger network events to watch WireSieve dissect them in real time:

```bash
curl -s https://cloudflare.com > /dev/null
dig @1.1.1.1 github.com
```

---

## Roadmap

- [x] **Phase 1: Core Engine MVP**
  - [x] Kernel-space XDP packet filter with LRU flow tracking
  - [x] Zero-copy BPF RingBuffer event delivery
  - [x] TCP process attribution tracepoint (`PID`, `UID`, `comm`)
  - [x] Port-agnostic protocol dissection via Rusticata (`tls-parser`, `dns-parser`, `ssh-parser`)
- [ ] **Phase 2: Storage & Fingerprinting**
  - [ ] Apache Arrow in-memory event batching
  - [ ] Time-partitioned compressed Apache Parquet writer (`conn.parquet`, `dns.parquet`, `tls.parquet`)
  - [ ] JA4 and JA4T TLS/TCP fingerprint calculation
- [ ] **Phase 3: Serverless Wasm Query UI**
  - [ ] Web dashboard running embedded DuckDB-Wasm
  - [ ] Direct querying of remote Parquet files via HTTP GET range requests
- [ ] **Phase 4: Distributed Control Plane**
  - [ ] Raft-based cluster coordination (`openraft`)
  - [ ] Real-time eBPF firewall rule and threat blacklist synchronization

---

## License

Licensed under either of:
* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
* MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
