use pnet::datalink::MacAddr;
use pnet::packet::Packet;
use pnet::packet::arp::ArpPacket;
use pnet::packet::ethernet::EtherType;
use pnet::packet::ethernet::EtherTypes;
use pnet::packet::ethernet::EthernetPacket;
use pnet::packet::icmp::IcmpCode;
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::icmp::IcmpType;
use pnet::packet::icmpv6::Icmpv6Code;
use pnet::packet::icmpv6::Icmpv6Packet;
use pnet::packet::icmpv6::Icmpv6Type;
use pnet::packet::ip::IpNextHeaderProtocol;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;
use rapidhash::v3::rapidhash_v3_seeded;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::sync::Arc;
use tracing::debug;

use crate::SECRETS;

pub(crate) const ETHERNET_HEADER_SIZE: usize = 14;
pub(crate) const ARP_HEADER_SIZE: usize = 28;
pub(crate) const IPV4_HEADER_SIZE: usize = 20;
pub(crate) const IPV6_HEADER_SIZE: usize = 40;
pub(crate) const TCP_HEADER_SIZE: usize = 20;
pub(crate) const UDP_HEADER_SIZE: usize = 8;
pub(crate) const ICMP_ECHO_HEADER_SIZE: usize = 8;
// big enough to store all data
pub(crate) const PNET_BUFF_SIZE: usize = 32 * 1024;

pub(crate) const ICMPV6_NS_HEADER_SIZE: usize = 32;
pub(crate) const ICMPV6_RA_HEADER_SIZE: usize = 16;
// pub(crate) const ICMPV6_NA_HEADER_SIZE: usize = 32;
pub(crate) const ICMPV6_ER_HEADER_SIZE: usize = 8;
pub(crate) const ICMPV6_NI_HEADER_SIZE: usize = 32;

/// If the ICMP message is a Destination Unreachable,
/// Time Exceeded, Parameter Problem, or Source Quench,
/// the Internet header plus the first 64 bits of the original datagram's data are returned.
/// The remaining 32 bits of the ICMP message header are unused and must be zero.
/// From RFC 792 – Internet Control Message Protocol (ICMP) https://datatracker.ietf.org/doc/html/rfc792#page-6
fn get_icmp_payload(icmp_packet: &IcmpPacket) -> Arc<[u8]> {
    let icmp_type = icmp_packet.get_icmp_type();
    let icmp_payload = icmp_packet.payload();
    match icmp_type.0 {
        0 | 3 | 5 | 8 | 11 | 12 => {
            // 0: Echo Reply,
            // 3: Destination Unreachable
            // 5: Redirect
            // 8: Echo Request
            // 11: Time Exceeded
            // 12: Parameter Problem
            let fix_payload = &icmp_payload[4..];
            Arc::from(fix_payload)
        }
        _ => Arc::from(icmp_payload),
    }
}

fn get_icmp_payload_fast(icmp_packet: &[u8]) -> &[u8] {
    let icmp_type = icmp_packet[0];
    match icmp_type {
        0 | 3 | 5 | 8 | 11 | 12 => {
            // 0: Echo Reply,
            // 3: Destination Unreachable
            // 5: Redirect
            // 8: Echo Request
            // 11: Time Exceeded
            // 12: Parameter Problem
            &icmp_packet[8..]
        }
        _ => &icmp_packet[4..],
    }
}

fn get_icmpv6_payload(icmpv6_packet: &Icmpv6Packet) -> Arc<[u8]> {
    let icmpv6_type = icmpv6_packet.get_icmpv6_type();
    let icmpv6_payload = icmpv6_packet.payload();
    match icmpv6_type.0 {
        1 | 2 | 3 | 4 | 128 | 129 => {
            // 1: Destination Unreachable
            // 2: Packet Too Big
            // 3: Time Exceeded
            // 4: Parameter Problem
            // 128: Echo Request
            // 129: Echo Reply
            let fix_payload = &icmpv6_payload[4..];
            Arc::from(fix_payload)
        }
        _ => Arc::from(icmpv6_payload),
    }
}

fn get_icmpv6_payload_fast(icmpv6_packet: &[u8]) -> &[u8] {
    let icmpv6_type = icmpv6_packet[0];
    match icmpv6_type {
        1 | 2 | 3 | 4 | 128 | 129 => {
            // 1: Destination Unreachable
            // 2: Packet Too Big
            // 3: Time Exceeded
            // 4: Parameter Problem
            // 128: Echo Request
            // 129: Echo Reply
            &icmpv6_packet[8..]
        }
        _ => &icmpv6_packet[4..],
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Layer2Filter {
    #[allow(unused)]
    pub(crate) name: String,
    pub(crate) src_mac: Option<MacAddr>, // response packet src mac
    pub(crate) dst_mac: Option<MacAddr>, // response packet dst mac
    pub(crate) ether_type: Option<EtherType>, // reponse packet ethernet type
}

pub(crate) fn l2_hash(ethernet_packet: &[u8]) -> u64 {
    let slice = &ethernet_packet[0..14];
    rapidhash_v3_seeded(slice, &SECRETS)
}

impl Layer2Filter {
    pub(crate) fn gen_hash(&self) -> u64 {
        let mut out = [0u8; 14];
        match self.dst_mac {
            Some(d) => out[0..6].copy_from_slice(&d.octets()),
            None => (),
        }
        match self.src_mac {
            Some(s) => out[6..12].copy_from_slice(&s.octets()),
            None => (),
        }
        // let val: u16 = 0x1234;
        // let be = val.to_be_bytes();  // [0x12, 0x34]
        // let le = val.to_le_bytes();  // [0x34, 0x12]
        match self.ether_type {
            Some(t) => out[12..14].copy_from_slice(&t.0.to_be_bytes()),
            None => (),
        }

        rapidhash_v3_seeded(&out, &SECRETS)
    }
    pub(crate) fn check_fast(&self, ethernet_packet: &[u8]) -> bool {
        if let Some(src_mac) = self.src_mac {
            if &ethernet_packet[6..12] != src_mac.octets() {
                return false; // early stop
            }
        }
        if let Some(dst_mac) = self.dst_mac {
            if &ethernet_packet[0..6] != dst_mac.octets() {
                return false;
            }
        }
        if let Some(ether_type) = self.ether_type {
            let packet_ether_type = EtherType::new(u16::from_be_bytes([
                ethernet_packet[12],
                ethernet_packet[13],
            ]));
            if packet_ether_type != ether_type {
                return false;
            }
        }
        true
    }
    pub(crate) fn check(&self, ethernet_packet: &[u8]) -> bool {
        let ethernet_packet = match EthernetPacket::new(&ethernet_packet) {
            Some(ethernet_packet) => ethernet_packet,
            None => return false,
        };
        match self.src_mac {
            Some(src_mac) => {
                if ethernet_packet.get_source() != src_mac {
                    return false; // early stop
                }
            }
            None => (), // wild match
        };

        match self.dst_mac {
            Some(dst_mac) => {
                if ethernet_packet.get_destination() != dst_mac {
                    return false;
                }
            }
            None => (),
        };
        match self.ether_type {
            Some(ether_type) => {
                if ether_type != ethernet_packet.get_ethertype() {
                    return false;
                }
            }
            None => (),
        };
        true
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Layer3Filter {
    #[allow(unused)]
    pub(crate) name: String,
    pub(crate) layer2: Option<Layer2Filter>,
    pub(crate) src_addr: Option<IpAddr>, // response packet
    pub(crate) dst_addr: Option<IpAddr>, // response packet
}

pub(crate) fn l3_hash(ethernet_packet: &[u8]) -> u64 {
    let ethertype = EtherType::new(u16::from_be_bytes([
        ethernet_packet[12],
        ethernet_packet[13],
    ]));
    let ip_packet = &ethernet_packet[ETHERNET_HEADER_SIZE..];

    match ethertype {
        EtherTypes::Ipv4 => rapidhash_v3_seeded(&ip_packet[12..20], &SECRETS),
        EtherTypes::Ipv6 => rapidhash_v3_seeded(&ip_packet[8..40], &SECRETS),
        EtherTypes::Arp => {
            // ARP is on layer 2.5, but here we consider it as layer 3.
            let mut out = [0u8; 8];
            // src addr
            out[0..4].copy_from_slice(&ip_packet[14..18]);
            // dst addr
            out[4..8].copy_from_slice(&ip_packet[24..28]);
            rapidhash_v3_seeded(&out, &SECRETS)
        }
        _ => 0,
    }
}

impl Layer3Filter {
    pub(crate) fn gen_l2_hash(&self) -> u64 {
        match &self.layer2 {
            Some(l2) => l2.gen_hash(),
            None => 0,
        }
    }
    pub(crate) fn gen_l3_hash(&self) -> u64 {
        let mut out = [0u8; 32];
        let mut is_ipv4 = true;
        match self.src_addr {
            Some(s) => match s {
                IpAddr::V4(a) => out[0..4].copy_from_slice(&a.octets()),
                IpAddr::V6(a) => {
                    out[0..16].copy_from_slice(&a.octets());
                    is_ipv4 = false;
                }
            },
            None => (),
        }
        match self.dst_addr {
            Some(d) => match d {
                IpAddr::V4(a) => out[4..8].copy_from_slice(&a.octets()),
                IpAddr::V6(a) => {
                    out[16..32].copy_from_slice(&a.octets());
                    is_ipv4 = false;
                }
            },
            None => (),
        }

        if is_ipv4 {
            rapidhash_v3_seeded(&out[0..8], &SECRETS)
        } else {
            rapidhash_v3_seeded(&out, &SECRETS)
        }
    }
    pub(crate) fn check_fast(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer2 {
            Some(layers) => layers.check_fast(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }

        let ethertype = EtherType::new(u16::from_be_bytes([
            ethernet_packet[12],
            ethernet_packet[13],
        ]));
        let ethernet_payload = &ethernet_packet[ETHERNET_HEADER_SIZE..];

        match ethertype {
            EtherTypes::Ipv4 => {
                match self.src_addr {
                    Some(src_addr) => match src_addr {
                        IpAddr::V4(src_ipv4) => {
                            if ethernet_payload[12..16] != src_ipv4.octets() {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                match self.dst_addr {
                    Some(dst_addr) => match dst_addr {
                        IpAddr::V4(dst_ipv4) => {
                            if ethernet_payload[16..20] != dst_ipv4.octets() {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                true
            }
            EtherTypes::Ipv6 => {
                match self.src_addr {
                    Some(src_addr) => match src_addr {
                        IpAddr::V6(src_ipv6) => {
                            if ethernet_payload[8..24] != src_ipv6.octets() {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                match self.dst_addr {
                    Some(dst_addr) => match dst_addr {
                        IpAddr::V6(dst_ipv6) => {
                            if ethernet_payload[24..40] != dst_ipv6.octets() {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                true
            }
            EtherTypes::Arp => {
                // ARP is on layer 2.5, but here we consider it as layer 3.
                match self.src_addr {
                    Some(src_addr) => match src_addr {
                        IpAddr::V4(src_ipv4) => {
                            let arp_sender = Ipv4Addr::new(
                                ethernet_payload[14],
                                ethernet_payload[15],
                                ethernet_payload[16],
                                ethernet_payload[17],
                            );
                            if arp_sender != src_ipv4 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                match self.dst_addr {
                    Some(dst_addr) => match dst_addr {
                        IpAddr::V4(dst_ipv4) => {
                            let arp_target = Ipv4Addr::new(
                                ethernet_payload[24],
                                ethernet_payload[25],
                                ethernet_payload[26],
                                ethernet_payload[27],
                            );
                            if arp_target != dst_ipv4 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                };
                true
            }
            _ => false,
        }
    }
    pub(crate) fn check(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer2 {
            Some(layers) => layers.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }
        let ethernet_packet = match EthernetPacket::new(&ethernet_packet) {
            Some(ethernet_packet) => ethernet_packet,
            None => return false,
        };
        match ethernet_packet.get_ethertype() {
            EtherTypes::Ipv4 => {
                let ipv4_packet = match Ipv4Packet::new(ethernet_packet.payload()) {
                    Some(i) => i,
                    None => return false,
                };
                match self.src_addr {
                    Some(src_addr) => match src_addr {
                        IpAddr::V4(src_ipv4) => {
                            if ipv4_packet.get_source() != src_ipv4 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                match self.dst_addr {
                    Some(dst_addr) => match dst_addr {
                        IpAddr::V4(dst_ipv4) => {
                            if ipv4_packet.get_destination() != dst_ipv4 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                true
            }
            EtherTypes::Ipv6 => {
                let ipv6_packet = match Ipv6Packet::new(ethernet_packet.payload()) {
                    Some(i) => i,
                    None => return false,
                };
                match self.src_addr {
                    Some(src_addr) => match src_addr {
                        IpAddr::V6(src_ipv6) => {
                            if ipv6_packet.get_source() != src_ipv6 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                match self.dst_addr {
                    Some(dst_addr) => match dst_addr {
                        IpAddr::V6(dst_ipv6) => {
                            if ipv6_packet.get_destination() != dst_ipv6 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                true
            }
            EtherTypes::Arp => {
                // ARP is on layer 2.5, but here we consider it as layer 3.
                let arp_packet = match ArpPacket::new(ethernet_packet.payload()) {
                    Some(a) => a,
                    None => return false,
                };
                match self.src_addr {
                    Some(src_addr) => match src_addr {
                        IpAddr::V4(src_ipv4) => {
                            if arp_packet.get_sender_proto_addr() != src_ipv4 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                }
                match self.dst_addr {
                    Some(dst_addr) => match dst_addr {
                        IpAddr::V4(dst_ipv4) => {
                            if arp_packet.get_target_proto_addr() != dst_ipv4 {
                                return false;
                            }
                        }
                        _ => return false,
                    },
                    None => (),
                };
                true
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Layer4FilterTcpUdp {
    #[allow(unused)]
    pub(crate) name: String,
    pub(crate) layer3: Option<Layer3Filter>,
    pub(crate) src_port: Option<u16>, // response tcp or udp packet src port
    pub(crate) dst_port: Option<u16>, // response tcp or udp packet dst port
    pub(crate) flag: Option<u8>,      // response tcp packet flag, only for tcp packet
}

pub(crate) fn l4_tcp_udp_hash(ethernet_packet: &[u8], ignore_flag: bool) -> u64 {
    let mut out = [0u8; 5];
    let ethertype = EtherType::new(u16::from_be_bytes([
        ethernet_packet[12],
        ethernet_packet[13],
    ]));
    let ip_packet = &ethernet_packet[ETHERNET_HEADER_SIZE..];
    match ethertype {
        EtherTypes::Ipv4 => {
            let protocol = IpNextHeaderProtocol::new(ip_packet[9]);
            match protocol {
                IpNextHeaderProtocols::Tcp => {
                    let tcp_packet = &ip_packet[IPV4_HEADER_SIZE..];
                    // 0, 1 -> src port
                    // 2, 3 -> dst port
                    // let src_port = u16::from_be_bytes([tcp_packet[0], tcp_packet[1]]);
                    // let dst_port = u16::from_be_bytes([tcp_packet[2], tcp_packet[3]]);
                    // debug!("sp {}, dp {}", src_port, dst_port);
                    out[0..4].copy_from_slice(&tcp_packet[0..4]);
                    if !ignore_flag {
                        // flag
                        out[4] = tcp_packet[13];
                    }
                }
                IpNextHeaderProtocols::Udp => {
                    let udp_packet = &ip_packet[IPV4_HEADER_SIZE..];
                    out[0..4].copy_from_slice(&udp_packet[0..4]);
                }
                _ => (),
            }
        }
        EtherTypes::Ipv6 => {
            let next_header = ip_packet[6];
            if next_header == IpNextHeaderProtocols::Tcp.0 {
                let tcp_packet = &ip_packet[IPV4_HEADER_SIZE..];
                // 0, 1 -> src port
                // 2, 3 -> dst port
                out[0..4].copy_from_slice(&tcp_packet[0..4]);
                // flag
                out[4] = tcp_packet[13];
            } else if next_header == IpNextHeaderProtocols::Udp.0 {
                let udp_packet = &ip_packet[IPV4_HEADER_SIZE..];
                out[0..4].copy_from_slice(&udp_packet[0..4]);
            } else {
                // not tcp or udp
            }
        }
        _ => (),
    }
    let x = rapidhash_v3_seeded(&out, &SECRETS);
    // debug!("packet out: {:?} [{}]", &out, x);
    x
}

impl Layer4FilterTcpUdp {
    pub(crate) fn gen_l2_hash(&self) -> u64 {
        match &self.layer3 {
            Some(l3) => match &l3.layer2 {
                Some(l2) => l2.gen_hash(),
                None => 0,
            },
            None => 0,
        }
    }
    pub(crate) fn gen_l3_hash(&self) -> u64 {
        match &self.layer3 {
            Some(l3) => l3.gen_l3_hash(),
            None => 0,
        }
    }
    pub(crate) fn gen_l4_hash(&self) -> u64 {
        // debug!("gen -> sp {:?}, dp {:?}", self.src_port, self.dst_port);
        let mut out = [0u8; 5];
        match self.src_port {
            Some(s) => out[0..2].copy_from_slice(&s.to_be_bytes()),
            None => (),
        }
        match self.dst_port {
            Some(d) => out[2..4].copy_from_slice(&d.to_be_bytes()),
            None => (),
        }
        match self.flag {
            Some(f) => out[4] = f,
            None => (),
        }
        let x = rapidhash_v3_seeded(&out, &SECRETS);
        // debug!("gen out: {:?} [{}]", &out, x);
        x
    }
    pub(crate) fn get_ip_and_port(&self) -> Option<(IpAddr, u16)> {
        if let Some(layer3) = &self.layer3 {
            if let Some(src_port) = self.src_port {
                if let Some(src_addr) = layer3.src_addr {
                    return Some((src_addr, src_port));
                }
            }
        }
        None
    }
    pub(crate) fn check_fast(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer3 {
            Some(layer3) => layer3.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }

        let ethertype = EtherType::new(u16::from_be_bytes([
            ethernet_packet[12],
            ethernet_packet[13],
        ]));
        let ethernet_payload = &ethernet_packet[ETHERNET_HEADER_SIZE..];
        match ethertype {
            EtherTypes::Ipv4 => {
                let protocol = IpNextHeaderProtocol::new(ethernet_payload[9]);
                match protocol {
                    IpNextHeaderProtocols::Tcp => {
                        let tcp_packet = &ethernet_payload[IPV4_HEADER_SIZE..];
                        let src_port = u16::from_be_bytes([tcp_packet[0], tcp_packet[1]]);
                        let dst_port = u16::from_be_bytes([tcp_packet[2], tcp_packet[3]]);
                        if let Some(flag) = self.flag {
                            if tcp_packet[13] != flag {
                                return false;
                            }
                        }
                        match self.src_port {
                            Some(src_port_filter) => {
                                if src_port_filter != src_port {
                                    return false;
                                }
                            }
                            None => (),
                        }
                        match self.dst_port {
                            Some(dst_port_filter) => {
                                if dst_port_filter != dst_port {
                                    return false;
                                }
                            }
                            None => (),
                        }
                        true
                    }
                    IpNextHeaderProtocols::Udp => {
                        let udp_packet = &ethernet_payload[IPV4_HEADER_SIZE..];
                        let src_port = u16::from_be_bytes([udp_packet[0], udp_packet[1]]);
                        let dst_port = u16::from_be_bytes([udp_packet[2], udp_packet[3]]);
                        match self.src_port {
                            Some(src_port_filter) => {
                                if src_port_filter != src_port {
                                    return false;
                                }
                            }
                            None => (),
                        }
                        match self.dst_port {
                            Some(dst_port_filter) => {
                                if dst_port_filter != dst_port {
                                    return false;
                                }
                            }
                            None => (),
                        }
                        true
                    }
                    _ => false, // not tcp or udp
                }
            }
            EtherTypes::Ipv6 => {
                let next_header = ethernet_payload[6];
                if next_header == IpNextHeaderProtocols::Tcp.0 {
                    let tcp_packet = &ethernet_payload[IPV6_HEADER_SIZE..];
                    let src_port = u16::from_be_bytes([tcp_packet[0], tcp_packet[1]]);
                    let dst_port = u16::from_be_bytes([tcp_packet[2], tcp_packet[3]]);
                    if let Some(flag) = self.flag {
                        if tcp_packet[13] != flag {
                            return false;
                        }
                    }
                    match self.src_port {
                        Some(src_port_filter) => {
                            if src_port_filter != src_port {
                                return false;
                            }
                        }
                        None => (),
                    }
                    match self.dst_port {
                        Some(dst_port_filter) => {
                            if dst_port_filter != dst_port {
                                return false;
                            }
                        }
                        None => (),
                    }
                } else if next_header == IpNextHeaderProtocols::Udp.0 {
                    let udp_packet = &ethernet_payload[IPV6_HEADER_SIZE..];
                    let src_port = u16::from_be_bytes([udp_packet[0], udp_packet[1]]);
                    let dst_port = u16::from_be_bytes([udp_packet[2], udp_packet[3]]);
                    match self.src_port {
                        Some(src_port_filter) => {
                            if src_port_filter != src_port {
                                return false;
                            }
                        }
                        None => (),
                    }
                    match self.dst_port {
                        Some(dst_port_filter) => {
                            if dst_port_filter != dst_port {
                                return false;
                            }
                        }
                        None => (),
                    }
                } else {
                    // not tcp or udp
                    return false;
                }
                true
            }
            _ => false,
        }
    }
    pub(crate) fn check(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer3 {
            Some(layer3) => layer3.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }
        let ethernet_packet = match EthernetPacket::new(&ethernet_packet) {
            Some(ethernet_packet) => ethernet_packet,
            None => return false,
        };
        let (r_src_port, r_dst_port) = match ethernet_packet.get_ethertype() {
            EtherTypes::Ipv4 => {
                let ipv4_packet = match Ipv4Packet::new(ethernet_packet.payload()) {
                    Some(i) => i,
                    None => return false,
                };
                match ipv4_packet.get_next_level_protocol() {
                    IpNextHeaderProtocols::Tcp => {
                        let tcp_packet = match TcpPacket::new(ipv4_packet.payload()) {
                            Some(t) => t,
                            None => return false,
                        };
                        if let Some(flag) = self.flag {
                            if tcp_packet.get_flags() != flag {
                                return false;
                            }
                        }
                        (tcp_packet.get_source(), tcp_packet.get_destination())
                    }
                    IpNextHeaderProtocols::Udp => {
                        let udp_packet = match UdpPacket::new(ipv4_packet.payload()) {
                            Some(t) => t,
                            None => return false,
                        };
                        (udp_packet.get_source(), udp_packet.get_destination())
                    }
                    _ => (0, 0),
                }
            }
            EtherTypes::Ipv6 => {
                let ipv6_packet = match Ipv6Packet::new(ethernet_packet.payload()) {
                    Some(i) => i,
                    None => return false,
                };
                match ipv6_packet.get_next_header() {
                    IpNextHeaderProtocols::Tcp => {
                        let tcp_packet = match TcpPacket::new(ipv6_packet.payload()) {
                            Some(t) => t,
                            None => return false,
                        };
                        if let Some(flag) = self.flag {
                            if tcp_packet.get_flags() != flag {
                                return false;
                            }
                        }
                        (tcp_packet.get_source(), tcp_packet.get_destination())
                    }
                    IpNextHeaderProtocols::Udp => {
                        let udp_packet = match UdpPacket::new(ipv6_packet.payload()) {
                            Some(t) => t,
                            None => return false,
                        };
                        (udp_packet.get_source(), udp_packet.get_destination())
                    }
                    _ => (0, 0),
                }
            }
            _ => (0, 0),
        };
        match self.src_port {
            Some(src_port) => {
                if src_port != r_src_port {
                    return false;
                }
            }
            None => (),
        };
        match self.dst_port {
            Some(dst_port) => {
                if dst_port != r_dst_port {
                    return false;
                }
            }
            None => (),
        };
        true
    }
}

/// Matches network layer data in icmp payload
#[derive(Debug, Clone, Copy)]
pub(crate) struct PayloadMatchIp {
    pub(crate) src_addr: Option<IpAddr>, // response packet
    pub(crate) dst_addr: Option<IpAddr>, // response packet
}

impl PayloadMatchIp {
    /// When the icmp payload contains ipv4 data
    pub(crate) fn check(&self, icmp_payload: &[u8]) -> bool {
        let ipv4_packet = match Ipv4Packet::new(icmp_payload) {
            Some(i) => i,
            None => return false,
        };
        match self.src_addr {
            Some(src_addr) => match src_addr {
                IpAddr::V4(src_ipv4) => {
                    if ipv4_packet.get_source() != src_ipv4 {
                        return false;
                    }
                }
                _ => return false,
            },
            None => (),
        }
        match self.dst_addr {
            Some(dst_addr) => match dst_addr {
                IpAddr::V4(dst_ipv4) => {
                    if ipv4_packet.get_destination() != dst_ipv4 {
                        return false;
                    }
                }
                _ => return false,
            },
            None => (),
        }
        true
    }
    /// When the icmp payload contains ipv6 data, and generally, icmpv6 is used at this time
    pub(crate) fn check6(&self, icmpv6_payload: &[u8]) -> bool {
        let ipv6_packet = match Ipv6Packet::new(icmpv6_payload) {
            Some(i) => i,
            None => return false,
        };
        match self.src_addr {
            Some(src_addr) => match src_addr {
                IpAddr::V6(src_ipv6) => {
                    if ipv6_packet.get_source() != src_ipv6 {
                        return false;
                    }
                }
                _ => return false,
            },
            None => (),
        };
        match self.dst_addr {
            Some(dst_addr) => match dst_addr {
                IpAddr::V6(dst_ipv6) => {
                    if ipv6_packet.get_destination() != dst_ipv6 {
                        return false;
                    }
                }
                _ => return false,
            },
            None => (),
        }
        true
    }
}

/// Matches the transport layer data in icmp payload
#[derive(Debug, Clone, Copy)]
pub(crate) struct PayloadMatchTcpUdp {
    pub(crate) layer3: Option<PayloadMatchIp>,
    pub(crate) src_port: Option<u16>, // response tcp or udp packet src port
    pub(crate) dst_port: Option<u16>, // response tcp or udp packet dst port
}

impl PayloadMatchTcpUdp {
    pub(crate) fn check(&self, icmp_payload: &[u8]) -> bool {
        let m1 = match self.layer3 {
            Some(layer3) => layer3.check(icmp_payload),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }
        let ipv4_packet = match Ipv4Packet::new(icmp_payload) {
            Some(i) => i,
            None => return false,
        };
        let (r_src_port, r_dst_port) = match ipv4_packet.get_next_level_protocol() {
            IpNextHeaderProtocols::Tcp => {
                let tcp_packet = match TcpPacket::new(ipv4_packet.payload()) {
                    Some(t) => t,
                    None => return false,
                };
                (tcp_packet.get_source(), tcp_packet.get_destination())
            }
            IpNextHeaderProtocols::Udp => {
                let udp_packet = match UdpPacket::new(ipv4_packet.payload()) {
                    Some(t) => t,
                    None => return false,
                };
                (udp_packet.get_source(), udp_packet.get_destination())
            }
            _ => (0, 0),
        };
        match self.src_port {
            Some(src_port) => {
                if src_port != r_src_port {
                    return false;
                }
            }
            None => (),
        }
        match self.dst_port {
            Some(dst_port) => {
                if dst_port != r_dst_port {
                    return false;
                }
            }
            None => (),
        }
        true
    }
    pub(crate) fn check6(&self, icmpv6_payload: &[u8]) -> bool {
        let m1 = match self.layer3 {
            Some(layer3) => layer3.check6(icmpv6_payload),
            None => true,
        };
        if !m1 {
            // ealry stop
            return false;
        }
        let ipv6_packet = match Ipv6Packet::new(icmpv6_payload) {
            Some(i) => i,
            None => return false,
        };
        let (r_src_port, r_dst_port) = match ipv6_packet.get_next_header() {
            IpNextHeaderProtocols::Tcp => {
                let tcp_packet = match TcpPacket::new(ipv6_packet.payload()) {
                    Some(t) => t,
                    None => return false,
                };
                (tcp_packet.get_source(), tcp_packet.get_destination())
            }
            IpNextHeaderProtocols::Udp => {
                let udp_packet = match UdpPacket::new(ipv6_packet.payload()) {
                    Some(t) => t,
                    None => return false,
                };
                (udp_packet.get_source(), udp_packet.get_destination())
            }
            _ => (0, 0),
        };
        match self.src_port {
            Some(src_port) => {
                if src_port != r_src_port {
                    return false;
                }
            }
            None => (),
        }
        match self.dst_port {
            Some(dst_port) => {
                if dst_port != r_dst_port {
                    return false;
                }
            }
            None => (),
        }
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PayloadMatchIcmp {
    pub(crate) layer3: Option<PayloadMatchIp>,
    pub(crate) icmp_type: Option<IcmpType>, // response icmp packet types
    pub(crate) icmp_code: Option<IcmpCode>, // response icmp packet codes
}

impl PayloadMatchIcmp {
    pub(crate) fn check(&self, icmp_payload: &[u8]) -> bool {
        let m1 = match self.layer3 {
            Some(layer3) => layer3.check(icmp_payload),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }
        let ipv4_packet = match Ipv4Packet::new(icmp_payload) {
            Some(i) => i,
            None => return false,
        };
        let (r_type, r_code) = match ipv4_packet.get_next_level_protocol() {
            IpNextHeaderProtocols::Icmp => match IcmpPacket::new(ipv4_packet.payload()) {
                Some(t) => (t.get_icmp_type(), t.get_icmp_code()),
                None => return false,
            },
            _ => return false,
        };
        match self.icmp_type {
            Some(t) => {
                if t != r_type {
                    return false;
                }
            }
            None => (),
        }
        match self.icmp_code {
            Some(c) => {
                if c != r_code {
                    return false;
                }
            }
            None => (),
        }
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PayloadMatchIcmpv6 {
    pub(crate) layer3: Option<PayloadMatchIp>,
    pub(crate) icmpv6_type: Option<Icmpv6Type>, // response icmp packet types
    pub(crate) icmpv6_code: Option<Icmpv6Code>, // response icmp packet codes
}

impl PayloadMatchIcmpv6 {
    pub(crate) fn check6(&self, icmpv6_payload: &[u8]) -> bool {
        let m1 = match self.layer3 {
            Some(layer3) => layer3.check6(icmpv6_payload),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }
        let ipv6_packet = match Ipv6Packet::new(icmpv6_payload) {
            Some(i) => i,
            None => return false,
        };
        let (r_types, r_codes) = match ipv6_packet.get_next_header() {
            IpNextHeaderProtocols::Icmpv6 => match Icmpv6Packet::new(ipv6_packet.payload()) {
                Some(t) => (t.get_icmpv6_type(), t.get_icmpv6_code()),
                None => return false,
            },
            _ => return false,
        };
        match self.icmpv6_type {
            Some(types) => {
                if types != r_types {
                    return false;
                }
            }
            None => (),
        }
        match self.icmpv6_code {
            Some(codes) => {
                if codes != r_codes {
                    return false;
                }
            }
            None => (),
        }
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum PayloadMatch {
    PayloadMatchTcpUdp(PayloadMatchTcpUdp),
    PayloadMatchIcmp(PayloadMatchIcmp),
    PayloadMatchIcmpv6(PayloadMatchIcmpv6),
}

/// Because when icmp returns raw data as icmp packet payload,
/// there is no indication whether it is ipv4 data or ipv6 data.
/// But generally speaking, if ipv4 data is sent, ipv4 will be returned,
/// and the same is true for ipv6, so users need to choose two different functions.
impl PayloadMatch {
    pub(crate) fn check(&self, icmp_payload: &[u8]) -> bool {
        match self {
            PayloadMatch::PayloadMatchTcpUdp(tcp_udp) => tcp_udp.check(icmp_payload),
            PayloadMatch::PayloadMatchIcmp(icmp) => icmp.check(icmp_payload),
            PayloadMatch::PayloadMatchIcmpv6(_) => false,
        }
    }
    pub(crate) fn check6(&self, icmpv6_payload: &[u8]) -> bool {
        match self {
            PayloadMatch::PayloadMatchTcpUdp(tcp_udp) => tcp_udp.check6(icmpv6_payload),
            PayloadMatch::PayloadMatchIcmpv6(icmpv6) => icmpv6.check6(icmpv6_payload),
            PayloadMatch::PayloadMatchIcmp(_) => false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Layer4FilterIcmp {
    #[allow(unused)]
    pub(crate) name: String,
    pub(crate) layer3: Option<Layer3Filter>,
    pub(crate) icmp_type: Option<IcmpType>, // response icmp packet types
    pub(crate) icmp_code: Option<IcmpCode>, // response icmp packet codes
    pub(crate) payload: Option<PayloadMatch>, // used to confirm which port the data packet is from
}

pub(crate) fn l4_icmp_hash(ethernet_packet: &[u8]) -> u64 {
    let mut out = [0u8; 2];
    let ethertype = EtherType::new(u16::from_be_bytes([
        ethernet_packet[12],
        ethernet_packet[13],
    ]));
    let ip_packet = &ethernet_packet[ETHERNET_HEADER_SIZE..];
    match ethertype {
        EtherTypes::Ipv4 => {
            let protocol = IpNextHeaderProtocol::new(ip_packet[9]);
            if protocol == IpNextHeaderProtocols::Icmp {
                let ihl = ip_packet[0] & 0x0f;
                let header_len = (ihl as usize) * 4;
                let icmp_packet = &ip_packet[header_len..];
                // type and code
                out[0..2].copy_from_slice(&icmp_packet[0..2]);
            }
        }
        _ => (),
    }
    rapidhash_v3_seeded(&out, &SECRETS)
}

impl Layer4FilterIcmp {
    pub(crate) fn gen_l2_hash(&self) -> u64 {
        match &self.layer3 {
            Some(l3) => match &l3.layer2 {
                Some(l2) => l2.gen_hash(),
                None => 0,
            },
            None => 0,
        }
    }
    pub(crate) fn gen_l3_hash(&self) -> u64 {
        match &self.layer3 {
            Some(l3) => l3.gen_l3_hash(),
            None => 0,
        }
    }
    pub(crate) fn gen_l4_hash(&self) -> u64 {
        let mut out = [0u8; 2];
        match self.icmp_type {
            Some(t) => out[0] = t.0,
            None => (),
        }
        match self.icmp_code {
            Some(c) => out[1] = c.0,
            None => (),
        }

        rapidhash_v3_seeded(&out, &SECRETS)
    }
    pub(crate) fn get_ip(&self) -> Option<IpAddr> {
        if let Some(layer3) = &self.layer3 {
            if let Some(src_addr) = layer3.src_addr {
                return Some(src_addr);
            }
        }
        None
    }
    pub(crate) fn check_fast(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer3 {
            Some(layer3) => layer3.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }

        let ethertype = EtherType::new(u16::from_be_bytes([
            ethernet_packet[12],
            ethernet_packet[13],
        ]));
        let ip_packet = &ethernet_packet[ETHERNET_HEADER_SIZE..];

        let (r_type, r_code, icmp_payload) = match ethertype {
            EtherTypes::Ipv4 => {
                let protocol = IpNextHeaderProtocol::new(ip_packet[9]);
                if protocol != IpNextHeaderProtocols::Icmp {
                    return false;
                }
                let ihl = ip_packet[0] & 0x0f;
                let header_len = (ihl as usize) * 4;
                let icmp_packet = &ip_packet[header_len..];
                let icmp_type = icmp_packet[0];
                let icmp_code = icmp_packet[1];
                let icmp_payload = get_icmp_payload_fast(icmp_packet);

                (icmp_type, icmp_code, icmp_payload)
            }
            _ => return false,
        };

        match &self.icmp_type {
            Some(icmp_types) => {
                if icmp_types.0 != r_type {
                    return false;
                }
            }
            None => (),
        }
        match &self.icmp_code {
            Some(icmp_codes) => {
                if icmp_codes.0 != r_code {
                    return false;
                }
            }
            None => (),
        }
        match self.payload {
            // I didn't implement the fast method here due to check payload is not use very often.
            Some(payload) => payload.check(&icmp_payload),
            None => true,
        }
    }
    pub(crate) fn check(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer3 {
            Some(layer3) => layer3.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }
        let ethernet_packet = match EthernetPacket::new(&ethernet_packet) {
            Some(ethernet_packet) => ethernet_packet,
            None => return false,
        };
        let (r_type, r_code, icmp_payload) = match ethernet_packet.get_ethertype() {
            EtherTypes::Ipv4 => {
                let ipv4_packet = match Ipv4Packet::new(ethernet_packet.payload()) {
                    Some(i) => i,
                    None => return false,
                };
                match ipv4_packet.get_next_level_protocol() {
                    IpNextHeaderProtocols::Icmp => match IcmpPacket::new(ipv4_packet.payload()) {
                        Some(icmp_packet) => (
                            icmp_packet.get_icmp_type(),
                            icmp_packet.get_icmp_code(),
                            get_icmp_payload(&icmp_packet),
                        ),
                        None => return false,
                    },
                    _ => return false,
                }
            }
            _ => return false,
        };
        match &self.icmp_type {
            Some(icmp_types) => {
                if *icmp_types != r_type {
                    return false;
                }
            }
            None => (),
        }
        match &self.icmp_code {
            Some(icmp_codes) => {
                if *icmp_codes != r_code {
                    return false;
                }
            }
            None => (),
        }
        match self.payload {
            Some(payload) => payload.check(&icmp_payload),
            None => true,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Layer4FilterIcmpv6 {
    #[allow(unused)]
    pub(crate) name: String,
    pub(crate) layer3: Option<Layer3Filter>,
    pub(crate) icmpv6_type: Option<Icmpv6Type>, // response icmp packet types
    pub(crate) icmpv6_code: Option<Icmpv6Code>, // response icmp packet codes
    pub(crate) payload: Option<PayloadMatch>,
}

pub(crate) fn l4_icmpv6_hash(ethernet_packet: &[u8]) -> u64 {
    let mut out = [0u8; 2];
    let ethertype = EtherType::new(u16::from_be_bytes([
        ethernet_packet[12],
        ethernet_packet[13],
    ]));
    let ip_packet = &ethernet_packet[ETHERNET_HEADER_SIZE..];
    match ethertype {
        EtherTypes::Ipv6 => {
            let protocol = IpNextHeaderProtocol::new(ip_packet[9]);
            if protocol == IpNextHeaderProtocols::Icmpv6 {
                let next_header = IpNextHeaderProtocol::new(ip_packet[6]);
                if next_header == IpNextHeaderProtocols::Icmpv6 {
                    let icmpv6_packet = &ip_packet[IPV6_HEADER_SIZE..];
                    // type and code
                    out[0..2].copy_from_slice(&icmpv6_packet[0..2]);
                }
            }
        }
        _ => (),
    }
    rapidhash_v3_seeded(&out, &SECRETS)
}

impl Layer4FilterIcmpv6 {
    pub(crate) fn gen_l2_hash(&self) -> u64 {
        match &self.layer3 {
            Some(l3) => match &l3.layer2 {
                Some(l2) => l2.gen_hash(),
                None => 0,
            },
            None => 0,
        }
    }
    pub(crate) fn gen_l3_hash(&self) -> u64 {
        match &self.layer3 {
            Some(l3) => l3.gen_l3_hash(),
            None => 0,
        }
    }
    pub(crate) fn gen_l4_hash(&self) -> u64 {
        let mut out = [0u8; 2];
        match self.icmpv6_type {
            Some(t) => out[0] = t.0,
            None => (),
        }
        match self.icmpv6_code {
            Some(c) => out[1] = c.0,
            None => (),
        }

        rapidhash_v3_seeded(&out, &SECRETS)
    }
    pub(crate) fn get_ip(&self) -> Option<IpAddr> {
        if let Some(layer3) = &self.layer3 {
            if let Some(src_addr) = layer3.src_addr {
                return Some(src_addr);
            }
        }
        None
    }
    pub(crate) fn check_fast(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer3 {
            Some(layer3) => layer3.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }

        let ethertype = EtherType::new(u16::from_be_bytes([
            ethernet_packet[12],
            ethernet_packet[13],
        ]));
        let ip_packet = &ethernet_packet[ETHERNET_HEADER_SIZE..];
        match ethertype {
            EtherTypes::Ipv6 => {
                let next_header = IpNextHeaderProtocol::new(ip_packet[6]);
                if next_header != IpNextHeaderProtocols::Icmpv6 {
                    return false;
                }
                let icmpv6_packet = &ip_packet[IPV6_HEADER_SIZE..];
                let icmpv6_type = icmpv6_packet[0];
                let icmpv6_code = icmpv6_packet[1];
                let icmpv6_payload = get_icmpv6_payload_fast(icmpv6_packet);

                match &self.icmpv6_type {
                    Some(icmpv6_types) => {
                        if icmpv6_types.0 != icmpv6_type {
                            return false;
                        }
                    }
                    None => (),
                }
                match &self.icmpv6_code {
                    Some(icmpv6_codes) => {
                        if icmpv6_codes.0 != icmpv6_code {
                            return false;
                        }
                    }
                    None => (),
                }
                match self.payload {
                    Some(payload) => payload.check6(&icmpv6_payload),
                    None => true,
                }
            }
            _ => false,
        }
    }
    pub(crate) fn check(&self, ethernet_packet: &[u8]) -> bool {
        let m1 = match &self.layer3 {
            Some(layer3) => layer3.check(ethernet_packet),
            None => true,
        };
        if !m1 {
            // early stop
            return false;
        }

        let ethernet_packet = match EthernetPacket::new(&ethernet_packet) {
            Some(ethernet_packet) => ethernet_packet,
            None => return false,
        };
        let (r_type, r_code, icmpv6_payload) = match ethernet_packet.get_ethertype() {
            EtherTypes::Ipv6 => {
                let ipv6_packet = match Ipv6Packet::new(ethernet_packet.payload()) {
                    Some(i) => i,
                    None => return false,
                };
                match ipv6_packet.get_next_header() {
                    IpNextHeaderProtocols::Icmpv6 => {
                        match Icmpv6Packet::new(ipv6_packet.payload()) {
                            Some(icmpv6_packet) => (
                                icmpv6_packet.get_icmpv6_type(),
                                icmpv6_packet.get_icmpv6_code(),
                                get_icmpv6_payload(&icmpv6_packet),
                            ),
                            None => return false,
                        }
                    }
                    _ => return false,
                }
            }
            _ => return false,
        };
        match &self.icmpv6_type {
            Some(icmp_types) => {
                if *icmp_types != r_type {
                    return false;
                }
            }
            None => (),
        }
        match &self.icmpv6_code {
            Some(icmp_codes) => {
                if *icmp_codes != r_code {
                    return false;
                }
            }
            None => (),
        }
        match self.payload {
            Some(payload) => payload.check6(&icmpv6_payload),
            None => true,
        }
    }
}

/// or rules
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum PacketFilter {
    Layer2Filter(Layer2Filter),
    Layer3Filter(Layer3Filter),
    Layer4FilterTcpUdp(Layer4FilterTcpUdp),
    Layer4FilterIcmp(Layer4FilterIcmp),
    Layer4FilterIcmpv6(Layer4FilterIcmpv6),
}

impl PacketFilter {
    pub(crate) fn gen_l2_hash(&self) -> u64 {
        match self {
            PacketFilter::Layer2Filter(l2) => l2.gen_hash(),
            PacketFilter::Layer3Filter(l3) => l3.gen_l2_hash(),
            PacketFilter::Layer4FilterTcpUdp(tcp_udp) => tcp_udp.gen_l2_hash(),
            PacketFilter::Layer4FilterIcmp(icmp) => icmp.gen_l2_hash(),
            PacketFilter::Layer4FilterIcmpv6(icmpv6) => icmpv6.gen_l2_hash(),
        }
    }
    pub(crate) fn gen_l3_hash(&self) -> u64 {
        match self {
            PacketFilter::Layer3Filter(l3) => l3.gen_l3_hash(),
            PacketFilter::Layer4FilterTcpUdp(tcp_udp) => tcp_udp.gen_l3_hash(),
            PacketFilter::Layer4FilterIcmp(icmp) => icmp.gen_l3_hash(),
            PacketFilter::Layer4FilterIcmpv6(icmpv6) => icmpv6.gen_l3_hash(),
            _ => 0,
        }
    }
    pub(crate) fn gen_l4_hash(&self) -> u64 {
        match self {
            PacketFilter::Layer4FilterTcpUdp(tcp_udp) => tcp_udp.gen_l4_hash(),
            PacketFilter::Layer4FilterIcmp(icmp) => icmp.gen_l4_hash(),
            PacketFilter::Layer4FilterIcmpv6(icmpv6) => icmpv6.gen_l4_hash(),
            _ => 0,
        }
    }
    /// The very fast check function.
    pub(crate) fn check_fast(&self, ethernet_packet: &[u8]) -> bool {
        if ethernet_packet.len() > 0 {
            match self {
                PacketFilter::Layer2Filter(l2) => l2.check_fast(ethernet_packet),
                PacketFilter::Layer3Filter(l3) => l3.check_fast(ethernet_packet),
                PacketFilter::Layer4FilterTcpUdp(tcp_udp) => tcp_udp.check_fast(ethernet_packet),
                PacketFilter::Layer4FilterIcmp(icmp) => icmp.check_fast(ethernet_packet),
                PacketFilter::Layer4FilterIcmpv6(icmpv6) => icmpv6.check_fast(ethernet_packet),
            }
        } else {
            false
        }
    }
    /// This function is very readable,
    /// but because it needs to parse data packets frequently,
    /// its efficiency is not as high as `check_fast()`.
    pub(crate) fn check(&self, ethernet_packet: &[u8]) -> bool {
        if ethernet_packet.len() > 0 {
            match self {
                PacketFilter::Layer2Filter(l2) => l2.check(ethernet_packet),
                PacketFilter::Layer3Filter(l3) => l3.check(ethernet_packet),
                PacketFilter::Layer4FilterTcpUdp(tcp_udp) => tcp_udp.check(ethernet_packet),
                PacketFilter::Layer4FilterIcmp(icmp) => icmp.check(ethernet_packet),
                PacketFilter::Layer4FilterIcmpv6(icmpv6) => icmpv6.check(ethernet_packet),
            }
        } else {
            false
        }
    }
    #[allow(unused)]
    pub(crate) fn get_name(&self) -> String {
        match self {
            PacketFilter::Layer2Filter(l2) => l2.name.clone(),
            PacketFilter::Layer3Filter(l3) => l3.name.clone(),
            PacketFilter::Layer4FilterTcpUdp(tcp_udp) => tcp_udp.name.clone(),
            PacketFilter::Layer4FilterIcmp(icmp) => icmp.name.clone(),
            PacketFilter::Layer4FilterIcmpv6(icmpv6) => icmpv6.name.clone(),
        }
    }
    pub(crate) fn get_icmp_ip(&self) -> Option<IpAddr> {
        match self {
            PacketFilter::Layer4FilterIcmp(icmp) => {
                if let Some(layer3) = &icmp.layer3 {
                    if let Some(src_addr) = layer3.src_addr {
                        return Some(src_addr);
                    }
                }
            }
            PacketFilter::Layer4FilterIcmpv6(icmpv6) => {
                if let Some(layer3) = &icmpv6.layer3 {
                    if let Some(src_addr) = layer3.src_addr {
                        return Some(src_addr);
                    }
                }
            }
            _ => (),
        }
        None
    }
}

/// Solicited-node multicast MAC.
pub(crate) fn ipv6_solicited_node_multicast_mac(ip: Ipv6Addr) -> MacAddr {
    let ip_octets = ip.octets();
    // 33:33:FF:xx:xx:xx
    MacAddr::new(
        0x33,
        0x33,
        0xFF,
        ip_octets[13],
        ip_octets[14],
        ip_octets[15],
    )
}

/// All-Routers multicast MAC.
pub(crate) fn ipv6_all_routers_multicast_mac() -> MacAddr {
    // 33:33:00:00:00:02
    MacAddr::new(0x33, 0x33, 0x00, 0x00, 0x00, 0x02)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet::datalink;
    use pnet::datalink::Channel;
    use pnet::datalink::ChannelType;
    use pnet::datalink::Config;
    use pnet::datalink::channel;
    use pnet::packet::icmp::IcmpTypes;
    use pnet::packet::icmpv6::Icmpv6Types;
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::time::Duration;
    #[test]
    fn test_layer_match() {
        let data: Vec<u8> = vec![
            0x0, 0xc, 0x29, 0x5b, 0xbd, 0x5c, 0x0, 0xc, 0x29, 0x2c, 0x9, 0xe4, 0x8, 0x0, 0x45,
            0xc0, 0x0, 0x38, 0x1, 0xcd, 0x0, 0x0, 0x40, 0x1, 0xec, 0xdf, 0xc0, 0xa8, 0x5, 0x5,
            0xc0, 0xa8, 0x5, 0x3, 0x3, 0x3, 0x88, 0x6f, 0x0, 0x0, 0x0, 0x0, 0x45, 0x0, 0x0, 0x1c,
            0x81, 0x56, 0x40, 0x0, 0x40, 0x11, 0x2e, 0x22, 0xc0, 0xa8, 0x5, 0x3, 0xc0, 0xa8, 0x5,
            0x5, 0x73, 0xa, 0x1f, 0x90, 0x0, 0x8, 0xe1, 0xea,
        ];
        let dst_ipv4 = Ipv4Addr::new(192, 168, 5, 5);
        let src_ipv4 = Ipv4Addr::new(192, 168, 5, 3);
        let dst_port = 8080;
        let src_port = 29450;
        let layer3 = Layer3Filter {
            name: String::from("test layer3"),
            layer2: None,
            src_addr: Some(dst_ipv4.into()),
            dst_addr: Some(src_ipv4.into()),
        };
        let payload_ip = PayloadMatchIp {
            src_addr: Some(src_ipv4.into()),
            dst_addr: Some(dst_ipv4.into()),
        };
        let payload_tcp_udp = PayloadMatchTcpUdp {
            layer3: Some(payload_ip),
            src_port: Some(src_port),
            dst_port: Some(dst_port),
        };
        let payload = PayloadMatch::PayloadMatchTcpUdp(payload_tcp_udp);
        let layer4_icmp = Layer4FilterIcmp {
            name: String::from("test icmp").to_string(),
            layer3: Some(layer3),
            icmp_type: None,
            icmp_code: None,
            payload: Some(payload),
        };
        let layer_match = PacketFilter::Layer4FilterIcmp(layer4_icmp);
        let x = layer_match.check(&data);
        println!("match ret: {}", x);
    }
    #[test]
    fn test_layer_match2() {
        let data = vec![
            0x0, 0xc, 0x29, 0x5b, 0xbd, 0x5c, 0x0, 0xc, 0x29, 0x2c, 0x9, 0xe4, 0x86, 0xdd, 0x60,
            0x0, 0x0, 0x0, 0x0, 0x20, 0x3a, 0xff, 0xfe, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2,
            0xc, 0x29, 0xff, 0xfe, 0x2c, 0x9, 0xe4, 0xfe, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2,
            0xc, 0x29, 0xff, 0xfe, 0x5b, 0xbd, 0x5c, 0x88, 0x0, 0x97, 0x8, 0x60, 0x0, 0x0, 0x0,
            0xfe, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2, 0xc, 0x29, 0xff, 0xfe, 0x2c, 0x9, 0xe4,
            0x2, 0x1, 0x0, 0xc, 0x29, 0x2c, 0x9, 0xe4,
        ];
        let dst_ipv6 = Ipv6Addr::from_str("fe80::20c:29ff:fe2c:9e4").unwrap();
        let src_ipv6 = Ipv6Addr::from_str("fe80::20c:29ff:fe5b:bd5c").unwrap();
        let layer3 = Layer3Filter {
            name: String::from("test layer3"),
            layer2: None,
            src_addr: Some(dst_ipv6.into()),
            dst_addr: Some(src_ipv6.into()),
        };
        let layer4_icmpv6 = Layer4FilterIcmpv6 {
            name: String::from("test icmpv6").to_string(),
            layer3: Some(layer3),
            icmpv6_type: Some(Icmpv6Types::NeighborAdvert),
            icmpv6_code: None,
            payload: None,
        };
        let layer_match = PacketFilter::Layer4FilterIcmpv6(layer4_icmpv6);
        let x = layer_match.check(&data);
        println!("match ret: {}", x);
    }
    #[test]
    fn test_layer_match3() {
        let src_ipv4 = Ipv4Addr::new(192, 168, 5, 3);
        let dst_ipv4 = Ipv4Addr::new(192, 168, 1, 3);
        let src_port = 45982;
        let dst_port = 33434;
        let layer3 = Layer3Filter {
            name: String::from("test layer3"),
            layer2: None,
            src_addr: None,
            dst_addr: Some(src_ipv4.into()),
        };
        // set the icmp payload matchs
        let payload_ip = PayloadMatchIp {
            src_addr: Some(src_ipv4.into()),
            dst_addr: Some(dst_ipv4.into()),
        };
        let payload_tcp_udp = PayloadMatchTcpUdp {
            layer3: Some(payload_ip),
            src_port: Some(src_port),
            dst_port: Some(dst_port),
        };
        let payload = PayloadMatch::PayloadMatchTcpUdp(payload_tcp_udp);
        let layer4_icmp = Layer4FilterIcmp {
            name: String::from("test icmp").to_string(),
            layer3: Some(layer3),
            icmp_type: Some(IcmpTypes::TimeExceeded),
            icmp_code: None,
            payload: Some(payload),
        };
        let layer_match_icmp_time_exceeded = PacketFilter::Layer4FilterIcmp(layer4_icmp);

        let data = vec![
            0x0, 0xc, 0x29, 0x5b, 0xbd, 0x5c, 0x0, 0x50, 0x56, 0xff, 0xa6, 0x97, 0x8, 0x0, 0x45,
            0x0, 0x0, 0x58, 0xe, 0x7f, 0x0, 0x0, 0x80, 0x1, 0xa0, 0xd0, 0xc0, 0xa8, 0x5, 0x2, 0xc0,
            0xa8, 0x5, 0x3, 0xb, 0x0, 0x7c, 0x90, 0x0, 0x0, 0x0, 0x0, 0x45, 0x0, 0x0, 0x3c, 0x9b,
            0x2f, 0x40, 0x0, 0x1, 0x11, 0x57, 0x2b, 0xc0, 0xa8, 0x5, 0x3, 0xc0, 0xa8, 0x1, 0x3,
            0xb3, 0x9e, 0x82, 0x9a, 0x0, 0x28, 0x4d, 0x9, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
            0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54,
            0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
        ];

        let ret = layer_match_icmp_time_exceeded.check(&data);
        println!("{}", ret);
    }
    #[test]
    fn test_layer_match4() {
        let src_ipv4 = Ipv4Addr::new(192, 168, 5, 3);
        let dst_ipv4 = Ipv4Addr::new(192, 168, 1, 3);
        let src_port = 59470;
        let dst_port = 80;

        let layer3 = Layer3Filter {
            name: String::from("test layer3"),
            layer2: None,
            src_addr: None, // usually this is the address of the router, not the address of the target machine.
            dst_addr: Some(src_ipv4.into()),
        };
        let payload_ip = PayloadMatchIp {
            src_addr: Some(src_ipv4.into()),
            dst_addr: Some(dst_ipv4.into()),
        };
        let payload_tcp_udp = PayloadMatchTcpUdp {
            layer3: Some(payload_ip),
            src_port: Some(src_port),
            dst_port: Some(dst_port),
        };
        let payload = PayloadMatch::PayloadMatchTcpUdp(payload_tcp_udp);
        let layer4_icmp = Layer4FilterIcmp {
            name: String::from("test icmp").to_string(),
            layer3: Some(layer3),
            icmp_type: Some(IcmpTypes::TimeExceeded),
            icmp_code: None,
            payload: Some(payload),
        };
        let layer_match_icmp_time_exceeded = PacketFilter::Layer4FilterIcmp(layer4_icmp);

        let data = vec![
            0x0, 0xc, 0x29, 0x5b, 0xbd, 0x5c, 0x0, 0x50, 0x56, 0xff, 0xa6, 0x97, 0x8, 0x0, 0x45,
            0x0, 0x0, 0x58, 0x7, 0x5e, 0x0, 0x0, 0x80, 0x1, 0xa7, 0xf1, 0xc0, 0xa8, 0x5, 0x2, 0xc0,
            0xa8, 0x5, 0x3, 0xb, 0x0, 0x7c, 0x85, 0x0, 0x0, 0x0, 0x0, 0x45, 0x0, 0x0, 0x3c, 0x8a,
            0x1f, 0x40, 0x0, 0x1, 0x6, 0x68, 0x46, 0xc0, 0xa8, 0x5, 0x3, 0xc0, 0xa8, 0x1, 0x3,
            0xe8, 0x4e, 0x0, 0x50, 0xb9, 0xc5, 0x70, 0x4a, 0x0, 0x0, 0x0, 0x0, 0xa0, 0x2, 0x16,
            0xd0, 0xf2, 0x92, 0x0, 0x0, 0x2, 0x4, 0x5, 0xb4, 0x4, 0x2, 0x8, 0xa, 0x78, 0x46, 0x2c,
            0x56, 0x0, 0x0, 0x0, 0x0, 0x1, 0x3, 0x3, 0x2,
        ];

        let ret = layer_match_icmp_time_exceeded.check(&data);
        println!("{}", ret);
    }
    #[test]
    fn test_layer_match5() {
        let src_ipv4 = Ipv4Addr::new(192, 168, 5, 3);
        let dst_ipv4 = Ipv4Addr::new(192, 168, 1, 3);
        let src_port = 26845;
        let dst_port = 80;

        let layer3 = Layer3Filter {
            name: String::from("test layer3"),
            layer2: None,
            src_addr: Some(dst_ipv4.into()),
            dst_addr: Some(src_ipv4.into()),
        };
        let layer4_tcp_udp = Layer4FilterTcpUdp {
            name: String::from("test tcp_udp").to_string(),
            layer3: Some(layer3),
            src_port: Some(dst_port),
            dst_port: Some(src_port),
            flag: None,
        };
        let layer_match_tcp = PacketFilter::Layer4FilterTcpUdp(layer4_tcp_udp);

        let data = [
            0x0, 0xc, 0x29, 0x5b, 0xbd, 0x5c, 0x0, 0x50, 0x56, 0xff, 0xa6, 0x97, 0x8, 0x0, 0x45,
            0x0, 0x0, 0x28, 0xd, 0x83, 0x0, 0x0, 0x80, 0x6, 0xa5, 0xf6, 0xc0, 0xa8, 0x1, 0x3, 0xc0,
            0xa8, 0x5, 0x3, 0x0, 0x50, 0x68, 0xdd, 0x48, 0xc4, 0x1, 0xc5, 0xbf, 0x34, 0xcb, 0x88,
            0x50, 0x14, 0xfa, 0xf0, 0xef, 0x14, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
        ];

        let ret = layer_match_tcp.check(&data);
        println!("{}", ret);
    }
    #[test]
    fn test_layer2_send() {
        let config = Config {
            write_buffer_size: PNET_BUFF_SIZE,
            read_buffer_size: PNET_BUFF_SIZE,
            read_timeout: Some(Duration::new(1, 0)),
            write_timeout: Some(Duration::new(1, 0)),
            channel_type: ChannelType::Layer2,
            bpf_fd_attempts: 1000,
            linux_fanout: None,
            promiscuous: false,
            socket_fd: None,
        };

        // let dst_ipv4 = Ipv4Addr::new(192, 168, 5, 5);
        let src_ipv4 = Ipv4Addr::new(192, 168, 5, 3);
        let mut interface = None;
        for i in &datalink::interfaces() {
            for n in &i.ips {
                if n.ip() == src_ipv4 {
                    interface = Some(i.clone());
                }
            }
        }

        let interface = interface.unwrap();

        let (mut sender, _) = match channel(&interface, config) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            _ => panic!("create datalink channel failed"),
        };

        // let data: Vec<u8> = vec![
        //     0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x8, 0x0, 0x45, 0x0, 0x0,
        //     0x3c, 0x84, 0x7c, 0x40, 0x0, 0x40, 0x6, 0xb8, 0x3d, 0x7f, 0x0, 0x0, 0x1, 0x7f, 0x0,
        //     0x0, 0x1, 0xbb, 0xee, 0x0, 0x50, 0xe4, 0xdf, 0xeb, 0x16, 0x0, 0x0, 0x0, 0x0, 0xa0, 0x2,
        //     0xff, 0xd7, 0xfe, 0x30, 0x0, 0x0, 0x2, 0x4, 0xff, 0xd7, 0x4, 0x2, 0x8, 0xa, 0xd4, 0xb8,
        //     0xfd, 0x6, 0x0, 0x0, 0x0, 0x0, 0x1, 0x3, 0x3, 0x7,
        // ];
        let data: Vec<u8> = vec![
            0x0, 0xc, 0x29, 0x2c, 0x9, 0xe4, 0x0, 0xc, 0x29, 0x5b, 0xbd, 0x5c, 0x8, 0x0, 0x45, 0x0,
            0x0, 0x28, 0x40, 0xaa, 0x0, 0x0, 0x3a, 0x6, 0xb4, 0xcd, 0xc0, 0xa8, 0x5, 0x3, 0xc0,
            0xa8, 0x5, 0x5, 0xc7, 0xec, 0x0, 0x50, 0x0, 0x0, 0x0, 0x0, 0x99, 0xb7, 0x60, 0xf6,
            0x50, 0x10, 0x4, 0x0, 0x5d, 0x91, 0x0, 0x0,
        ];
        let _ = sender.send_to(&data, None).unwrap();
    }
}
