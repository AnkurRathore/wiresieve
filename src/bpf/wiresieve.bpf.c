#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define ETH_P_IP 0x0800
#define MAX_PAYLOAD 512
#define MAX_INSPECT_PKTS 5

struct flow_key {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8  proto;
    __u8  pad[3];
};

struct proc_info {
    __u32 pid;
    __u32 uid;
    char  comm[16];
};

struct flow_state {
    __u64 start_ts;
    __u64 last_ts;
    __u64 bytes;
    __u32 pkts;
    __u8  tcp_flags_seen;
};

struct packet_event {
    __u64 ts_ns;
    struct flow_key key;
    __u64 total_bytes;
    __u32 total_pkts;
    __u32 pid;
    __u16 payload_len;
    __u8  tcp_flags;
    __u8  is_flow_end;
    char  comm[16];
    __u8  payload[MAX_PAYLOAD];
};

// 1. Flow table tracking 5-tuple metrics at line rate
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct flow_key);
    __type(value, struct flow_state);
} flow_table SEC(".maps");

// 2. Process Attribution Map: Maps source port (host order) -> Process Info
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u16);
    __type(value, struct proc_info);
} port_to_proc SEC(".maps");

// 3. Zero-copy RingBuffer to Rust Userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

// Hook 1: Kernel Socket State Tracepoint (Captures PID & Process Name on TCP connect!)
SEC("tp/sock/inet_sock_set_state")
int handle_sock_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    __u16 sport = ctx->sport;
    if (sport == 0)
        return 0;

    // Record PID and process name when socket transitions to SYN_SENT or ESTABLISHED
    struct proc_info p = {};
    p.pid = bpf_get_current_pid_tgid() >> 32;
    p.uid = bpf_get_current_uid_gid();
    if (p.pid > 0) {
        bpf_get_current_comm(&p.comm, sizeof(p.comm));
        bpf_map_update_elem(&port_to_proc, &sport, &p, BPF_ANY);
    }
    return 0;
}

// Hook 2: XDP Wire-Speed Packet Sieve
SEC("xdp")
int xdp_wiresieve(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u8 ihl = ip->ihl * 4;
    if (ihl < 20 || (void *)ip + ihl > data_end)
        return XDP_PASS;

    struct flow_key key = {};
    key.src_ip = ip->saddr;
    key.dst_ip = ip->daddr;
    key.proto  = ip->protocol;

    void *l4_hdr = (void *)ip + ihl;
    void *payload_ptr = NULL;
    __u8 tcp_flags = 0;
    bool is_fin_or_rst = false;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4_hdr;
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        key.src_port = tcp->source;
        key.dst_port = tcp->dest;
        tcp_flags = ((__u8 *)tcp)[13];
        if (tcp->fin || tcp->rst)
            is_fin_or_rst = true;

        __u8 doff = tcp->doff * 4;
        if (doff >= 20 && (void *)tcp + doff <= data_end) {
            payload_ptr = (void *)tcp + doff;
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4_hdr;
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;

        key.src_port = udp->source;
        key.dst_port = udp->dest;
        payload_ptr = (void *)(udp + 1);
    } else {
        return XDP_PASS;
    }

    __u64 now = bpf_ktime_get_ns();
    __u32 pkt_len = data_end - data;

    struct flow_state *state = bpf_map_lookup_elem(&flow_table, &key);
    if (!state) {
        struct flow_state new_state = {
            .start_ts = now,
            .last_ts = now,
            .bytes = pkt_len,
            .pkts = 1,
            .tcp_flags_seen = tcp_flags,
        };
        bpf_map_update_elem(&flow_table, &key, &new_state, BPF_ANY);
        state = bpf_map_lookup_elem(&flow_table, &key);
        if (!state)
            return XDP_PASS;
    } else {
        state->last_ts = now;
        __sync_fetch_and_add(&state->bytes, pkt_len);
        __sync_fetch_and_add(&state->pkts, 1);
        state->tcp_flags_seen |= tcp_flags;
    }

    // HEAD-OF-FLOW SIEVE: Ignore bulk encrypted data after first 5 packets!
    if (state->pkts > MAX_INSPECT_PKTS && !is_fin_or_rst) {
        return XDP_PASS;
    }

    struct packet_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return XDP_PASS;

    e->ts_ns = now;
    e->key = key;
    e->total_bytes = state->bytes;
    e->total_pkts = state->pkts;
    e->tcp_flags = state->tcp_flags_seen;
    e->is_flow_end = is_fin_or_rst ? 1 : 0;
    e->payload_len = 0;
    e->pid = 0;
    __builtin_memset(e->comm, 0, sizeof(e->comm));

    // Check if either src_port or dst_port maps to a local Linux process!
    __u16 sport_host = bpf_ntohs(key.src_port);
    __u16 dport_host = bpf_ntohs(key.dst_port);
    struct proc_info *proc = bpf_map_lookup_elem(&port_to_proc, &sport_host);
    if (!proc) {
        proc = bpf_map_lookup_elem(&port_to_proc, &dport_host);
    }
    if (proc) {
        e->pid = proc->pid;
        __builtin_memcpy(e->comm, proc->comm, sizeof(e->comm));
    }

    // Copy up to 512 bytes of L7 payload for zero-copy Rust dissection
    if (payload_ptr && payload_ptr < data_end) {
        __u32 avail = data_end - payload_ptr;
        __u32 copy_len = avail < MAX_PAYLOAD ? avail : MAX_PAYLOAD;
        if (copy_len > 0) {
            bpf_probe_read_kernel(e->payload, copy_len & (MAX_PAYLOAD - 1), payload_ptr);
            e->payload_len = copy_len;
        }
    }

    bpf_ringbuf_submit(e, 0);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
