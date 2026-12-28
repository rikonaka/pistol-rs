use pnet::datalink::MacAddr;
use pnet::packet::Packet;
use pnet::packet::ethernet::EtherTypes;
use pnet::packet::ethernet::EthernetPacket;
use pnet::packet::icmp::IcmpCode;
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::icmp::IcmpTypes;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4;
use pnet::packet::ipv4::Ipv4Flags;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::udp::MutableUdpPacket;
use pnet::packet::udp::ipv4_checksum;
use std::net::Ipv4Addr;
use std::panic::Location;
use std::sync::Arc;

use crate::SendPacketParam;
use crate::error::PistolError;
use crate::layer::IPV4_HEADER_SIZE;
use crate::layer::Layer3Filter;
use crate::layer::Layer4FilterIcmp;
use crate::layer::Layer4FilterTcpUdp;
use crate::layer::PacketFilter;
use crate::layer::PayloadMatch;
use crate::layer::PayloadMatchIp;
use crate::layer::PayloadMatchTcpUdp;
use crate::layer::UDP_HEADER_SIZE;
use crate::trace::HopStatus;

const UDP_DATA_SIZE: usize = 32;

pub(crate) fn build_udp_trace_packet(
    dst_mac: MacAddr,
    dst_ipv4: Ipv4Addr,
    dst_port: u16,
    src_mac: MacAddr,
    src_ipv4: Ipv4Addr,
    src_port: u16,
    if_name: String,
    ip_id: u16,
    ttl: u8,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    // ip header
    let mut ip_buff = [0u8; IPV4_HEADER_SIZE + UDP_HEADER_SIZE + UDP_DATA_SIZE];
    let mut ip_header = match MutableIpv4Packet::new(&mut ip_buff) {
        Some(p) => p,
        None => {
            return Err(PistolError::BuildPacketError {
                location: Location::caller().to_string(),
            });
        }
    };
    ip_header.set_version(4);
    ip_header.set_header_length(5);
    ip_header.set_total_length((IPV4_HEADER_SIZE + UDP_HEADER_SIZE + UDP_DATA_SIZE) as u16);
    ip_header.set_identification(ip_id);
    ip_header.set_flags(Ipv4Flags::DontFragment);
    ip_header.set_ttl(ttl);
    ip_header.set_next_level_protocol(IpNextHeaderProtocols::Udp);
    ip_header.set_source(src_ipv4);
    ip_header.set_destination(dst_ipv4);
    let c = ipv4::checksum(&ip_header.to_immutable());
    ip_header.set_checksum(c);

    // udp header
    let mut udp_header = match MutableUdpPacket::new(&mut ip_buff[IPV4_HEADER_SIZE..]) {
        Some(p) => p,
        None => {
            return Err(PistolError::BuildPacketError {
                location: Location::caller().to_string(),
            });
        }
    };
    udp_header.set_source(src_port);
    udp_header.set_destination(dst_port);
    udp_header.set_length((UDP_HEADER_SIZE + UDP_DATA_SIZE) as u16);
    let udp_payload = "@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_";
    assert_eq!(udp_payload.len(), UDP_DATA_SIZE);
    udp_header.set_payload(&udp_payload.as_bytes());
    let checksum = ipv4_checksum(&udp_header.to_immutable(), &src_ipv4, &dst_ipv4);
    udp_header.set_checksum(checksum);

    // generally speaking, the target random UDP port will not return any data.
    let layer3 = Layer3Filter {
        name: String::from("udp trace reply layer3 1"),
        layer2: None,
        src_addr: None, // usually this is the address of the router, not the address of the target machine.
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
        name: String::from("udp trace icmp 1"),
        layer3: Some(layer3),
        icmp_type: Some(IcmpTypes::TimeExceeded),
        icmp_code: None,
        payload: Some(payload),
    };
    let filter_1 = Arc::new(PacketFilter::Layer4FilterIcmp(layer4_icmp));

    // finally, the UDP packet arrives at the target machine.
    let layer3 = Layer3Filter {
        name: String::from("udp trace layer3 2"),
        layer2: None,
        src_addr: Some(dst_ipv4.into()),
        dst_addr: Some(src_ipv4.into()),
    };
    let layer4_icmp = Layer4FilterIcmp {
        name: String::from("udp trace icmp 2"),
        layer3: Some(layer3),
        icmp_type: Some(IcmpTypes::DestinationUnreachable),
        icmp_code: Some(IcmpCode(3)),
        payload: None,
    };
    let filter_2 = Arc::new(PacketFilter::Layer4FilterIcmp(layer4_icmp));

    // there is a small chance that the target's UDP port will be open.
    let layer3 = Layer3Filter {
        name: String::from("udp trace layer3 3"),
        layer2: None,
        src_addr: Some(dst_ipv4.into()),
        dst_addr: Some(src_ipv4.into()),
    };
    let layer4 = Layer4FilterTcpUdp {
        name: String::from("udp trace tcp_udp"),
        layer3: Some(layer3),
        src_port: Some(dst_port),
        dst_port: Some(src_port),
        flag: None,
    };
    let filter_3 = Arc::new(PacketFilter::Layer4FilterTcpUdp(layer4));

    let ip_buff = Arc::new(ip_buff);

    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        ethernet_type: EtherTypes::Ipv4,
        l3_payload: ip_buff,
        if_name,
        retransmit: 1,
    };

    Ok((spp, vec![filter_1, filter_2, filter_3]))
}

pub(crate) fn parse_udp_trace_response(eth_response: &[u8]) -> Result<HopStatus, PistolError> {
    if let Some(eth_packet) = EthernetPacket::new(&eth_response) {
        if eth_packet.get_ethertype() == EtherTypes::Ipv4 {
            if let Some(ip_packet) = Ipv4Packet::new(eth_packet.payload()) {
                match ip_packet.get_next_level_protocol() {
                    IpNextHeaderProtocols::Udp => {
                        // any udp response from target port (unusual)
                        let ret_ip = ip_packet.get_source();
                        return Ok(HopStatus::RecvReply(ret_ip.into()));
                    }
                    IpNextHeaderProtocols::Icmp => {
                        if let Some(icmp_packet) = IcmpPacket::new(ip_packet.payload()) {
                            let icmp_type = icmp_packet.get_icmp_type();
                            let icmp_code = icmp_packet.get_icmp_code();
                            let ret_ip = ip_packet.get_source();
                            if icmp_type == IcmpTypes::TimeExceeded {
                                return Ok(HopStatus::TimeExceeded(ret_ip.into()));
                            } else if icmp_type == IcmpTypes::DestinationUnreachable {
                                if icmp_code == IcmpCode(3) {
                                    // icmp type 3, code 3 (port unreachable)
                                    return Ok(HopStatus::Unreachable(ret_ip.into()));
                                }
                            }
                        }
                    }
                    _ => (),
                }
            }
        }
    }
    Ok(HopStatus::NoResponse)
}
