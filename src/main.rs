use anyhow::{Context, Result};
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{RingBufferBuilder, XdpFlags};
use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::time::Duration;
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extensions, parse_tls_plaintext,
};
pub mod fingerprints;

mod wiresieve {
    include!(concat!(env!("OUT_DIR"), "/wiresieve.skel.rs"));
}
use wiresieve::*;

#[repr(C)]
#[derive(Clone, Copy)]
struct FlowKey {
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    pad: [u8; 3],
}
#[repr(C)]
struct PacketEvent {
    ts_ns: u64,
    key: FlowKey,
    total_bytes: u64,
    total_pkts: u32,
    pid: u32,
    payload_len: u16,
    tcp_flags: u8,
    is_flow_end: u8,
    comm: [u8; 16],
    payload: [u8; 512],
}
unsafe impl plain::Plain for PacketEvent {}

fn extract_sni(ext_bytes: &[u8]) -> Option<String> {
    if let Ok((_, extensions)) = parse_tls_extensions(ext_bytes) {
        for ext in extensions {
            if let TlsExtension::SNI(sni_list) = ext {
                for (_, name_bytes) in sni_list {
                    if let Ok(sni) = std::str::from_utf8(name_bytes) {
                        return Some(sni.to_string());
                    }
                }
            }
        }
    }
    None
}

fn handle_event(data: &[u8]) -> i32 {
    // Deserialize the event data into a PacketEvent struct
    let mut event = MaybeUninit::<PacketEvent>::uninit();
    if plain::copy_from_bytes(unsafe { event.assume_init_mut() }, data).is_err() {
        return 0;
    }

    // Extract the event fields
    let ev = unsafe { event.assume_init() };
    let src_ip = Ipv4Addr::from(u32::from_be(ev.key.src_ip));
    let dst_ip = Ipv4Addr::from(u32::from_be(ev.key.dst_ip));
    let src_port = u16::from_be(ev.key.src_port);
    let dst_port = u16::from_be(ev.key.dst_port);

    // Extract the process name
    let proc_name = CStr::from_bytes_until_nul(&ev.comm)
        .ok()
        .and_then(|c| c.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");

    let proc_tag = if ev.pid > 0 {
        format!("[PID: {} ({})]", ev.pid, proc_name)
    } else {
        "[PID: external/kernel]".to_string()
    };

    // 1. Check if this is a Flow End (TCP FIN/RST) summary event
    if ev.is_flow_end == 1 {
        println!(
            "[CONN_END] {} {}:{} -> {}:{} | Pkts: {} | Bytes: {} | Flags: 0x{:02x}",
            proc_tag,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            ev.total_pkts,
            ev.total_bytes,
            ev.tcp_flags
        );
    }

    let payload = &ev.payload[..(ev.payload_len as usize).min(512)];
    if payload.is_empty() {
        return 0;
    }

    // 2. Port-Agnostic Zero-Copy Protocol Dissection (Rusticata)
    if let Ok((_, tls_record)) = parse_tls_plaintext(payload) {
        for msg in tls_record.msg {
            if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(ch)) = msg {
                let sni = ch
                    .ext
                    .and_then(extract_sni)
                    .unwrap_or_else(|| "none".to_string());
                println!(
                    "[TLS_HELLO] {} {}:{} -> {}:{} | SNI: {:?} | Version: {:?} | Ciphers: {}",
                    proc_tag,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    sni,
                    ch.version,
                    ch.ciphers.len()
                );
            }
        }
    } else if let Ok(dns_pkt) = dns_parser::Packet::parse(payload) {
        for q in dns_pkt.questions {
            println!(
                "[DNS_QUERY] {} {}:{} -> {}:{} | QName: {} ({:?})",
                proc_tag, src_ip, src_port, dst_ip, dst_port, q.qname, q.qtype
            );
        }
    } else if let Ok((_, res)) = ssh_parser::parse_ssh_identification(payload) {
        let sw = std::str::from_utf8(res.1.software).unwrap_or("unknown");
        println!(
            "🔑 [SSH_INIT]  {} {}:{} -> {}:{} | Software: {:?}",
            proc_tag, src_ip, src_port, dst_ip, dst_port, sw
        );
    }

    0
}

/// Resolves an interface name (e.g., "ens33", "eth0", "lo") to its Linux ifindex via sysfs.
fn get_ifindex(iface: &str) -> Result<i32> {
    let path = format!("/sys/class/net/{}/ifindex", iface);
    let content = std::fs::read_to_string(&path)
        .with_context(|| format!("Interface '{}' not found at {}", iface, path))?;
    content
        .trim()
        .parse::<i32>()
        .with_context(|| format!("Failed to parse ifindex from {}", path))
}

fn main() -> Result<()> {
    // Resolving the interface name to an ifindex
    let iface = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "ens33".to_string());
    let ifindex = get_ifindex(&iface)?;

    // Loading the BPF skeleton and attaching programs
    let skel_builder = WiresieveSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let open_skel = skel_builder.open(&mut open_object)?;
    let mut skel = open_skel.load()?;

    // 1. Attach Kernel Socket State Tracepoint (Process Attribution)
    skel.attach()
        .context("Failed to attach socket tracepoints")?;

    // 2. Attach XDP Program
    let _xdp_link = skel
        .progs
        .xdp_wiresieve
        .attach_xdp(ifindex as i32)
        .context("Failed to attach XDP program")?;

    println!("==================================================================");
    println!(
        "WireSieve Active on interface '{}' (ifindex: {})",
        iface, ifindex
    );
    println!("   • Kernel Socket Tracepoint: ATTACHED (PID/Process Attribution)");
    println!("   • XDP Head-of-Flow Sieve:   ATTACHED (First 5 pkts/flow)");
    println!("==================================================================");

    // Setting up the ring buffer and event polling
    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&skel.maps.events, handle_event)?;
    let rb = rb_builder.build()?;

    loop {
        rb.poll(Duration::from_millis(100))?;
    }
}
