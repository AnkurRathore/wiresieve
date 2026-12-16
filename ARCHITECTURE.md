# Architecture Design Document (ADD)

**Project Codename:** `WireSieve`  
**Status:** Working Draft (RFC 002 - Revision 2)  
**License:** Open Source (Apache 2.0 / MIT Dual License)  
**Target Substrate:** Modern Linux Kernel (v5.15+), eBPF/XDP, libbpf-rs, Tokio, Apache Arrow, WebAssembly (Wasm)

---

## 1. Executive Summary & Vision

`WireSieve` is a memory-safe, distributed network security monitor and flow telemetry engine designed to overcome the fundamental bottlenecks of legacy network monitoring tools (such as Zeek/Bro).

Where traditional monitors rely on passive switch taps (`AF_PACKET`/`libpcap`), userspace TCP stream reassembly, and centralized indexing clusters (Elasticsearch/OpenSearch), `WireSieve` introduces four architectural shifts:

1. **Head-of-Flow XDP Sifting:** Wire-speed packet classification at the NIC driver layer. Only the first $N$ packets of a connection (handshakes, metadata) are delivered to userspace; elephant flows are accounted for inside kernel maps at line rate.
2. **Deterministic Kernel Process Attribution:** Correlates network connections with the originating host process (`PID`, `UID`, and process name) via kernel socket tracepoints without requiring out-of-band log correlation.
3. **Memory Safety & 3-Tier Zero-Copy Dissection:** Protocol parsing implemented in safe Rust leveraging battle-tested `nom`-based combinators (Rusticata ecosystem), eliminating parser-level memory corruption CVEs.
4. **Serverless Columnar Observability:** Replaces index-heavy logging databases with structured Apache Parquet files queried client-side via in-browser **DuckDB-Wasm** using HTTP Range Requests.

```text
+---------------------------------------------------------------------------------------------------+
|                                       WIRESIEVE ARCHITECTURE                                      |
+---------------------------------------------------------------------------------------------------+
|  [ KERNEL SPACE (C eBPF CO-RE / vmlinux.h) ]                                                      |
|   +------------------------------------+       +-----------------------------------------------+  |
|   |  XDP / TC Ingress Hook             |       |  Socket State Tracepoints                     |  |
|   |  • 5-Tuple LRU Flow Table          |       |  • sock:inet_sock_set_state                   |  |
|   |  • Head-of-Flow Sifter (Pkts 1-5)  |       |  • Captures PID, UID, and comm on TCP connect |  |
|   +-----------------+------------------+       +-----------------------+-----------------------+  |
|                     |                                                  |                          |
|                     +-------------------------+------------------------+                          |
|                                               | BPF RingBuffer (BPF_MAP_TYPE_RINGBUF)             |
+-----------------------------------------------|---------------------------------------------------+
|  [ USER SPACE SENSOR DAEMON (Safe Rust) ]     |                                                   |
|                                               v                                                   |
|   +-------------------------------------------------------------------------------------------+   |
|   |  Worker Thread Pool (Pinned to NIC Queues)                                                |   |
|   |  +----------------------------+  +--------------------------+  +------------------------+ |   |
|   |  | Tier 1: Rusticata Parsers  |  | Tier 2: JA4+ Fingerprint |  | Tier 3: Opaque Head    | |   |
|   |  | (TLS SNI, DNS, SSH)        |  | (ClientHello & TCP Flags)|  | (Raw 256B for Wasm/SQL)| |   |
|   |  +-------------+--------------+  +-------------+------------+  +-----------+------------+ |   |
|   |                +-------------------------------+---------------------------+              |   |
|   |                                                v                                          |   |
|   |                            [ Apache Arrow RecordBatch Aggregator ]                        |   |
|   |                            [ Time-Windowed Parquet Column Writer ]                        |   |
|   +------------------------------------------------|------------------------------------------+   |
|                                                    v                                              |
+----------------------------------------------------|----------------------------------------------+
|  [ STORAGE & CONTROL PLANE ]                       |                                              |
|   +-----------------------------------+    +-------v------------------+                           |
|   |  Raft Consensus Cluster (openraft)|    |  Local FS / S3 / MinIO   |                           |
|   |  • Dynamic eBPF Drop Rule Sync    |    |  Partitioned .parquet    |                           |
|   |  • Node Health & Topology         |    |  (conn, dns, tls)        |                           |
|   +-----------------------------------+    +------------+-------------+                           |
|                                                         |                                         |
+---------------------------------------------------------|-----------------------------------------+
|  [ PRESENTATION & QUERY PLANE ]                         v                                         |
|   +-------------------------------------------------------------------------------------------+   |
|   |  Analyst Browser Client (React + DuckDB-Wasm Engine)                                      |   |
|   |  • Serverless In-Browser SQL Execution                                                    |   |
|   |  • Fetch Parquet Metadata and Row Groups via HTTP GET Range Requests                      |   |
|   +-------------------------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. Core Architectural Principles

1. **Kernel-Level Sifting (Head-of-Flow):** 90% of flow metadata exists within the first few packets. Bulk transfer packets are summarized in-kernel and never cross the RingBuffer into userspace.
2. **Dual-Mode Deployment Topology:**
   * **Host / Edge Mode:** Deployed on Kubernetes nodes or host servers. Utilizes socket tracepoints for native process attribution (`PID`, container identity).
   * **Core / SPAN Mode:** Deployed on network taps or switch mirror ports. Utilizes pure XDP flow tracking with in-map TCP flag reassembly.
3. **Zero-Copy Dissection:** Network payloads are cast directly from kernel-mapped memory into Rust slices, minimizing memory copying.
4. **OpenTelemetry Semantic Alignment:** Schemas natively map to OpenTelemetry Network Semantic Conventions while remaining compatible with standard Zeek log formats (`conn.log`, `dns.log`, `ssl.log`).
5. **Decoupled Data and Control Planes:** Data emission is lockless and asynchronous. Cluster synchronization (dynamic BPF filter distribution) is handled independently via Raft consensus.

---

## 3. Component Deep Dive

### Component 1: Kernel Ingestion Substrate (eBPF / XDP)
Implemented in C using **CO-RE (Compile Once – Run Everywhere)** and `vmlinux.h`:

* **`flow_table` (`BPF_MAP_TYPE_LRU_HASH`):** Maintains active 5-tuple metrics (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`). Under memory pressure, stale flows are automatically evicted without interrupting active inspection.
* **`port_to_proc` (`BPF_MAP_TYPE_LRU_HASH`):** Populated by tracepoint `tp/sock/inet_sock_set_state`. Captures the caller's `PID`, `UID`, and process name (`comm`) when a TCP socket transitions state.
* **`events` (`BPF_MAP_TYPE_RINGBUF`):** A lockless circular buffer delivering structured `PacketEvent` records to userspace.
* **Sifting Logic:** When `flow_state.pkts > MAX_INSPECT_PKTS` (default: 5) and the packet does not contain a `FIN` or `RST` flag, packet counters increment atomically in-kernel, and the packet is forwarded (`XDP_PASS`) without userspace ringbuffer submission.

### Component 2: 3-Tier Protocol Dissection Engine
To avoid the multi-year effort of hand-rolling parsers for hundreds of legacy protocols, WireSieve implements a tiered dissection model:

* **Tier 1 (Rusticata Nom Parsers):** Leverages proven, memory-safe parsers developed by the Suricata/ANSSI community:
  * `tls-parser`: TLS 1.2/1.3 ClientHello, SNI, supported ciphers, and extensions.
  * `dns-parser`: DNS queries, answer resource records, TTLs, and RCODEs.
  * `ssh-parser`: Protocol identification and software banner negotiation.
* **Tier 2 (Structural JA4+ Fingerprinting):** For encrypted traffic where payload parsing is impossible:
  * Generates JA4 client fingerprints directly from the raw ClientHello byte slice.
  * Generates JA4T fingerprints from TCP options and window sizes.
* **Tier 3 (Opaque Payload Capture):** For unsupported or proprietary protocols:
  * Captures up to 256 bytes of payload (`payload_head`) and stores it as raw binary alongside its Shannon entropy score.
  * Allows analysts to decode payloads at query time using DuckDB-Wasm user-defined functions (UDFs).

### Component 3: Storage & Columnar Serialization
Instead of streaming JSON lines to logging clusters:
* Ingested events are buffered into in-memory **Apache Arrow RecordBatches**.
* Buffered batches are flushed periodically as compressed **Apache Parquet files** (`zstd` / `snappy`), partitioned as:
  `stream_type={conn|dns|tls}/year=YYYY/month=MM/day=DD/hour=HH/node_id=NODE_ID/*.parquet`
* Files are written locally or uploaded directly to S3/MinIO compatible object stores.

### Component 4: In-Browser WASM Query Engine
Exploratory analytics bypass server-side search clusters entirely:
* The user interface runs an embedded **DuckDB-Wasm** engine directly inside the analyst's browser thread.
* Queries execute directly against remote Parquet files using **HTTP GET Range Requests**.
* The browser fetches only the necessary column headers, dictionary pages, and row groups, enabling fast filtering across multi-gigabyte datasets with zero dedicated search server infrastructure.

### Component 5: Distributed Control Plane (Raft Consensus)
For multi-sensor cluster coordination:
* Implemented via `openraft` over gRPC.
* Manages cluster health, active nodes, and sub-15ms distribution of dynamic eBPF drop rules and CIDR block blacklists across all running sensor nodes.

---

## 4. Schema Specifications (Zeek & OpenTelemetry Aligned)

### Flow Summary (`conn.parquet`)
| Column | Arrow Type | Description |
| :--- | :--- | :--- |
| `timestamp` | `Timestamp(Nanosecond)` | Flow initialization timestamp |
| `src_ip` | `Utf8` / `UInt32` | Source IPv4 address |
| `dst_ip` | `Utf8` / `UInt32` | Destination IPv4 address |
| `src_port` | `UInt16` | Source L4 port |
| `dst_port` | `UInt16` | Destination L4 port |
| `protocol` | `UInt8` | L4 Protocol (6 = TCP, 17 = UDP) |
| `pid` | `UInt32` | Originating host PID (0 if external/SPAN) |
| `process_name` | `Utf8` | Linux process name (`comm`) |
| `packets_total` | `UInt32` | Total accumulated packets in flow |
| `bytes_total` | `UInt64` | Total accumulated bytes in flow |
| `tcp_flags` | `UInt8` | Bitmask of all TCP flags observed |
| `duration_ms` | `Float64` | Total duration of flow in milliseconds |

### TLS Telemetry (`tls.parquet`)
| Column | Arrow Type | Description |
| :--- | :--- | :--- |
| `timestamp` | `Timestamp(Nanosecond)` | Event timestamp |
| `flow_id` | `FixedSizeBinary(16)` | Correlating 5-tuple flow hash |
| `sni` | `Utf8` | Server Name Indication hostname |
| `tls_version` | `UInt16` | Negotiated or offered TLS version |
| `ja4` | `Utf8` | Calculated JA4 client fingerprint |
| `cipher_count` | `UInt16` | Number of supported cipher suites |

### DNS Telemetry (`dns.parquet`)
| Column | Arrow Type | Description |
| :--- | :--- | :--- |
| `timestamp` | `Timestamp(Nanosecond)` | Event timestamp |
| `flow_id` | `FixedSizeBinary(16)` | Correlating 5-tuple flow hash |
| `query_name` | `Utf8` | Queried domain name (QName) |
| `query_type` | `UInt16` | DNS Resource Record type (A, AAAA, TXT, etc.) |
| `rcode` | `UInt8` | DNS Response Code (0 = NOERROR, 3 = NXDOMAIN) |
| `pid` | `UInt32` | Originating host PID |

---

## 5. Performance Budgets & Target Metrics

| Metric | Target | Technical Rationale |
| :--- | :--- | :--- |
| **XDP Sieve Overhead** | $< 15\text{ ns}$ per packet | Avoids packet drop on 40Gbps+ links during line-rate classification. |
| **Ring Buffer Transfer** | Zero-copy | Replaces user-to-kernel context-switching and syscall overhead. |
| **Sensor Memory Footprint** | $< 256\text{ MB}$ per core | Enables deployment as a lightweight Kubernetes DaemonSet or edge probe. |
| **Raft Policy Sync** | $< 15\text{ ms}$ cluster-wide | Fast distribution of malicious CIDR drop rules directly to kernel maps. |
| **Wasm Query Startup** | $< 1.5\text{ s}$ browser init | Embedded DuckDB-Wasm mounts remote Parquet files without server compute. |

---

## 6. Security & Failure Domains

* **Kernel Space Safety:** Enforced statically by the Linux Kernel BPF Verifier. All memory dereferences are bounded, and pointer arithmetic is mathematically validated against `data_end`.
* **Userspace Safety:** Core parsers avoid raw pointer arithmetic and unsafe blocks, using nom combinators with bounds validation.
* **Backpressure Handling:** When userspace consumers lag behind kernel emission, `bpf_ringbuf_reserve` safely returns `NULL`. Uncaptured packets drop to counters inside kernel maps without crashing the daemon or the OS.
