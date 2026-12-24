/* Scan */
use bitcode;
use chrono::DateTime;
use chrono::Local;
use crossnet::neigh::NeighborCache;
use crossnet::neigh::get_neighbor_cache;
use crossnet::route::RouteCache;
use crossnet::route::get_route_cache;
use netring::BpfFilter;
use netring::BpfFilterBuilder;
use pnet::datalink;
use pnet::datalink::MacAddr;
use pnet::packet::Packet;
use pnet::packet::arp::ArpPacket;
use pnet::packet::ethernet::EtherTypes;
use pnet::packet::ethernet::EthernetPacket;
use pnet::packet::icmpv6::Icmpv6Packet;
use pnet::packet::icmpv6::Icmpv6Types;
use pnet::packet::icmpv6::ndp::NeighborAdvertPacket;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv6::Ipv6Packet;
use prettytable::Cell;
use prettytable::Row;
use prettytable::Table;
use prettytable::row;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use std::time::Instant;
use subnetwork::Ipv4AddrExt;
use subnetwork::Ipv6AddrExt;
use tracing::debug;
use tracing::error;

pub(crate) mod arp;
pub(crate) mod ndp_ns;
pub(crate) mod ndp_ra;
pub(crate) mod tcp;
pub(crate) mod tcp6;
pub(crate) mod udp;
pub(crate) mod udp6;

use crate::LoopStates;
use crate::MacScanTarget;
use crate::NetInfo;
use crate::PacketFilter;
use crate::PistolStream;
use crate::PortScanTargetWithNetInfo;
use crate::SendPacketParam;
use crate::SendRate;

use crate::error::PistolError;
use crate::layer::ipv6_all_routers_multicast_mac;
use crate::layer::ipv6_solicited_node_multicast_mac;
use crate::layer::l2_hash;
use crate::layer::l3_hash;
use crate::layer::l4_icmp_hash;
use crate::layer::l4_tcp_udp_hash;
use crate::route::infer_interface;
use crate::route::infer_net_info;
use crate::scan::arp::build_arp_scan_buff;
use crate::scan::ndp_ns::build_ndp_ns_scan_packet;
use crate::scan::ndp_ra::build_ndp_ra_scan_packet;
use crate::utils::random_port;
use crate::utils::time_to_string;

#[derive(Debug, Clone)]
pub struct MacReport {
    pub addr: IpAddr,
    pub mac: Option<MacAddr>,
    /// Productions organization name.
    pub oui: String,
    /// The number of retries for this target, not all.
    pub retries: usize,
}

#[derive(Debug, Clone)]
pub struct MacScans {
    pub mac_reports: Vec<MacReport>,
    pub start_time: DateTime<Local>,
    pub finish_time: DateTime<Local>,
    max_retries: usize,
}

impl fmt::Display for MacScans {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut table = Table::new();
        table.add_row(Row::new(vec![
            Cell::new("Mac Scans").style_spec("c").with_hspan(5),
        ]));

        table.add_row(row![c -> "seq", c -> "addr", c -> "mac", c -> "oui", c-> "retries"]);

        // sorted the results
        let mut btm_addr: BTreeMap<IpAddr, Vec<MacReport>> = BTreeMap::new();
        for report in &self.mac_reports {
            if btm_addr.contains_key(&report.addr) {
                if let Some(v) = btm_addr.get_mut(&report.addr) {
                    v.push(report.clone());
                }
            } else {
                btm_addr.insert(report.addr, vec![report.clone()]);
            }
        }

        let mut alive_hosts = 0;
        let mut i = 1;
        for (addr, reports) in btm_addr {
            for (ind, report) in reports.iter().enumerate() {
                let rtt_str = if ind == 0 {
                    format!("{}", report.retries)
                } else {
                    format!("{} (DUP-{})", report.retries, ind + 1)
                };

                match report.mac {
                    Some(mac) => {
                        table.add_row(
                            row![c -> i, c -> addr, c -> mac, c -> report.oui, c -> rtt_str],
                        );
                        i += 1;
                        alive_hosts += 1;
                    }
                    None => (),
                }
            }
        }

        let total_cost = self.finish_time - self.start_time;
        let total_cost_str = time_to_string(Duration::from_secs_f32(total_cost.as_seconds_f32()));
        let summary = format!(
            "total cost: {}, alive hosts: {}, max retries: {}",
            total_cost_str, alive_hosts, self.max_retries
        );
        table.add_row(Row::new(vec![Cell::new(&summary).with_hspan(5)]));

        write!(f, "{}", table)
    }
}

impl MacScans {
    pub(crate) fn new(max_retries: usize) -> MacScans {
        MacScans {
            mac_reports: Vec::new(),
            start_time: Local::now(),
            finish_time: Local::now(),
            max_retries,
        }
    }
    pub(crate) fn finish(&mut self, mac_reports: Vec<MacReport>) {
        self.finish_time = Local::now();
        self.mac_reports = mac_reports;
    }
}

pub(crate) fn arp_scan_raw(
    dst_ipv4: Ipv4Addr,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
) -> Result<(Vec<MacAddr>, Duration), PistolError> {
    let start = Instant::now();
    let mut stream = PistolStream::new();
    let filter = Some(format!("arp and arp[6:2] = 2 and src host {dst_ipv4}"));
    stream.init(filter, if_name)?;

    let mut best_lip = 0;
    let mut best_interface = None;
    let mut best_src_ipv4 = None;
    // The target of an ARP scan can only be within the local network,
    // so the source address is set to the address with the longest common prefix found
    // in the interface.
    for interface in datalink::interfaces() {
        for ipn in &interface.ips {
            match ipn.ip() {
                IpAddr::V4(s) => {
                    let se = Ipv4AddrExt::from(s);
                    let lip = se.largest_identical_prefix(dst_ipv4);
                    if lip > best_lip {
                        best_lip = lip;
                        best_interface = Some(interface.clone());
                        best_src_ipv4 = Some(s.clone());
                    }
                }
                IpAddr::V6(_s) => (),
            }
        }
    }

    let interface = match best_interface {
        Some(i) => i,
        None => {
            return Err(PistolError::CanNotFoundInterface {
                addr: dst_ipv4.into(),
            });
        }
    };
    if interface.is_loopback() {
        return Ok((Vec::new(), Duration::ZERO));
    }
    let src_mac = interface.mac.ok_or(PistolError::CanNotFoundSrcMacAddress)?;
    let src_ipv4 = best_src_ipv4.ok_or(PistolError::CanNotFoundSrcAddress)?;

    // broadcast mac address
    let dst_mac = MacAddr::broadcast();
    let if_name = interface.name;

    debug!(
        "arp scan {} use interface {} and src mac {}",
        dst_ipv4, &if_name, src_mac,
    );
    let (arp_buff, filters) = build_arp_scan_buff(dst_ipv4, src_mac, src_ipv4)?;
    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: arp_buff.clone(),
        eth_type: EtherTypes::Arp,
        if_name: if_name,
        retransmit: 1,
    };

    let mut all_done = false;
    let mut macs = Vec::new();
    for i in 0..max_retries {
        if all_done {
            break;
        }
        debug!(
            "send arp scan packet to {}, retry: #{}/{}",
            dst_ipv4,
            i + 1,
            max_retries
        );
        stream.send_packet(spp.clone())?;
        let response = stream.recv_packet(timeout)?;
        for r in &response {
            for f in &filters {
                if f.check(r) {
                    match parse_mac_scan_response(r) {
                        Some((_addr, mac)) => {
                            if !macs.contains(&mac) {
                                macs.push(mac);
                                all_done = true;
                            }
                        }
                        None => (),
                    }
                    break;
                }
            }
        }
    }
    debug!("get macs {:?}", macs);
    Ok((macs, start.elapsed()))
}

fn get_arp_scan_buff(
    dst_ipv4: Ipv4Addr,
    src_addr: Option<IpAddr>,
    route_cache: &RouteCache,
    neigh_cache: &NeighborCache,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    let (ii, si) = infer_interface(dst_ipv4.into(), src_addr, neigh_cache, route_cache)?;
    let interface = match ii {
        Some(i) => i,
        None => {
            return Err(PistolError::CanNotFoundInterface {
                addr: dst_ipv4.into(),
            });
        }
    };
    let if_name = interface.name.clone();

    // broadcast mac address
    let dst_mac = MacAddr::broadcast();
    let src_mac = match interface.mac {
        Some(m) => m,
        None => return Err(PistolError::CanNotFoundSrcMacAddress),
    };

    let src_ipv4 = match si {
        IpAddr::V4(s) => s,
        _ => return Err(PistolError::AttackAddressNotMatch { addr: si }),
    };

    debug!("use interface {} and src ipv4 {}", if_name, src_ipv4);
    // only send here
    let (arp_buff, filters) = build_arp_scan_buff(dst_ipv4, src_mac, src_ipv4)?;

    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: arp_buff.clone(),
        eth_type: EtherTypes::Arp,
        if_name: if_name.clone(),
        retransmit: 1,
    };

    Ok((spp, filters))
}

pub(crate) fn ndp_ns_scan_raw(
    dst_ipv6: Ipv6Addr,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
) -> Result<(Vec<MacAddr>, Duration), PistolError> {
    let start = Instant::now();
    let mut stream = PistolStream::new();
    let filter = Some(format!(
        "icmp6 and icmp6[icmptype] == icmp6-neighboradvert and src host {dst_ipv6}",
    ));
    stream.init(filter, if_name)?;

    let mut best_lip = 0;
    let mut best_interface = None;
    let mut best_src_ipv6 = None;
    // The target of an ARP scan can only be within the local network,
    // so the source address is set to the address with the longest common prefix found
    // in the interface.
    for interface in datalink::interfaces() {
        for ipn in &interface.ips {
            match ipn.ip() {
                IpAddr::V6(s) => {
                    let se = Ipv6AddrExt::from(s);
                    let lip = se.largest_identical_prefix(dst_ipv6);
                    if lip > best_lip {
                        best_lip = lip;
                        best_interface = Some(interface.clone());
                        best_src_ipv6 = Some(s.clone());
                    }
                }
                IpAddr::V4(_s) => (),
            }
        }
    }

    let interface = match best_interface {
        Some(i) => i,
        None => {
            return Err(PistolError::CanNotFoundInterface {
                addr: dst_ipv6.into(),
            });
        }
    };
    if interface.is_loopback() {
        return Ok((Vec::new(), Duration::ZERO));
    }

    let if_name = interface.name.clone();
    let src_mac = interface.mac.ok_or(PistolError::CanNotFoundSrcMacAddress)?;
    let src_ipv6 = best_src_ipv6.ok_or(PistolError::CanNotFoundSrcAddress)?;

    let dst_mac = ipv6_solicited_node_multicast_mac(dst_ipv6);

    debug!("use interface {} and src ipv6 {}", &if_name, src_ipv6);
    let (ndp_ns_buff, filters) = build_ndp_ns_scan_packet(dst_ipv6, src_mac, src_ipv6)?;
    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: ndp_ns_buff.clone(),
        eth_type: EtherTypes::Ipv6,
        if_name: if_name.clone(),
        retransmit: 1,
    };

    let mut all_done = false;
    let mut macs = Vec::new();
    for i in 0..max_retries {
        if all_done {
            break;
        }
        debug!(
            "send ndp ns scan packet to {}, retry: #{}/{}",
            dst_ipv6,
            i + 1,
            max_retries
        );
        stream.send_packet(spp.clone())?;
        let response = stream.recv_packet(timeout)?;
        for r in &response {
            for f in &filters {
                if f.check(r) {
                    match parse_mac_scan_response(r) {
                        Some((_addr, mac)) => {
                            if !macs.contains(&mac) {
                                all_done = true;
                                macs.push(mac);
                            }
                        }
                        None => (),
                    }
                    break;
                }
            }
        }
    }

    Ok((macs, start.elapsed()))
}

pub(crate) fn get_ndp_ns_scan_buff(
    dst_ipv6: Ipv6Addr,
    src_addr: Option<IpAddr>,
    neigh_cache: &NeighborCache,
    route_cache: &RouteCache,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    let (ii, si) = infer_interface(dst_ipv6.into(), src_addr, neigh_cache, route_cache)?;

    let interface = match ii {
        Some(i) => i,
        None => {
            return Err(PistolError::CanNotFoundInterface {
                addr: dst_ipv6.into(),
            });
        }
    };

    let if_name = interface.name.clone();
    let src_mac = match interface.mac {
        Some(m) => m,
        None => return Err(PistolError::CanNotFoundSrcMacAddress),
    };
    let src_ipv6 = match si {
        IpAddr::V6(s) => s,
        _ => return Err(PistolError::AttackAddressNotMatch { addr: si }),
    };
    let dst_mac = ipv6_solicited_node_multicast_mac(dst_ipv6);

    debug!("use interface {} and src ipv6 {}", interface.name, src_ipv6);
    let (ndp_ns_buff, filters) = build_ndp_ns_scan_packet(dst_ipv6, src_mac, src_ipv6)?;

    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: ndp_ns_buff.clone(),
        eth_type: EtherTypes::Ipv6,
        if_name: if_name.clone(),
        retransmit: 1,
    };

    Ok((spp, filters))
}

pub(crate) fn ndp_ra_scan_raw(
    dst_ipv6: Ipv6Addr,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
) -> Result<(Vec<MacAddr>, Duration), PistolError> {
    let start = Instant::now();
    let mut stream = PistolStream::new();
    // We don't known the route address correctly here.
    let filter = Some(String::from(
        "icmp6 and icmp6[icmptype] == icmp6-routeradvert",
    ));
    stream.init(filter, if_name)?;

    let net_info = match infer_net_info(dst_ipv6.into(), None, timeout)? {
        Some(n) => n,
        None => return Err(PistolError::CanNotFoundNetInfo),
    };

    let interface = net_info.inferred_interface;
    if interface.is_loopback() {
        return Ok((Vec::new(), Duration::ZERO));
    }

    let if_name = interface.name.clone();
    let src_mac = net_info.inferred_src_mac;
    let src_ipv6 = match net_info.inferred_src_addr {
        IpAddr::V6(s) => s,
        _ => {
            return Err(PistolError::AttackAddressNotMatch {
                addr: net_info.inferred_src_addr,
            });
        }
    };

    let dst_mac = ipv6_all_routers_multicast_mac();

    debug!("use interface {} and src ipv6 {}", &if_name, src_ipv6);
    let (ndp_ra_buff, filters) = build_ndp_ra_scan_packet(src_mac, src_ipv6)?;
    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: ndp_ra_buff.clone(),
        eth_type: EtherTypes::Ipv6,
        if_name: if_name.clone(),
        retransmit: 1,
    };

    let mut all_done = false;
    let mut macs = Vec::new();
    for i in 0..max_retries {
        if all_done {
            break;
        }
        debug!(
            "send ndp ra scan packet to {}, retry: #{}/{}",
            dst_mac,
            i + 1,
            max_retries
        );
        stream.send_packet(spp.clone())?;
        let response = stream.recv_packet(timeout)?;
        for r in &response {
            for f in &filters {
                if f.check(r) {
                    match parse_mac_scan_response(r) {
                        Some((_addr, mac)) => {
                            if !macs.contains(&mac) {
                                all_done = true;
                                macs.push(mac);
                            }
                        }
                        None => (),
                    }
                    break;
                }
            }
        }
    }

    Ok((macs, start.elapsed()))
}

pub(crate) fn parse_mac_scan_response(eth_response: &[u8]) -> Option<(IpAddr, MacAddr)> {
    if eth_response.len() == 0 {
        return None;
    }

    let eth_packet = match EthernetPacket::new(eth_response) {
        Some(p) => p,
        None => return None,
    };

    match eth_packet.get_ethertype() {
        EtherTypes::Arp => {
            // arp on ipv4
            let arp_packet = match ArpPacket::new(eth_packet.payload()) {
                Some(p) => p,
                None => return None,
            };

            let mac = arp_packet.get_sender_hw_addr();
            let addr = arp_packet.get_sender_proto_addr();
            return Some((addr.into(), mac));
        }
        EtherTypes::Ipv6 => {
            // ndp ns on ipv6
            let ipv6_packet = match Ipv6Packet::new(eth_packet.payload()) {
                Some(p) => p,
                None => return None,
            };
            let addr = ipv6_packet.get_source();
            if ipv6_packet.get_next_header() == IpNextHeaderProtocols::Icmpv6 {
                let icmpv6_packet = match Icmpv6Packet::new(ipv6_packet.payload()) {
                    Some(p) => p,
                    None => return None,
                };
                match icmpv6_packet.get_icmpv6_type() {
                    Icmpv6Types::NeighborAdvert => {
                        let na_packet = match NeighborAdvertPacket::new(ipv6_packet.payload()) {
                            Some(p) => p,
                            None => return None,
                        };
                        for o in na_packet.get_options() {
                            if o.data.len() >= 6 {
                                let mac = MacAddr::new(
                                    o.data[0], o.data[1], o.data[2], o.data[3], o.data[4],
                                    o.data[5],
                                );
                                return Some((addr.into(), mac));
                            }
                        }
                    }
                    Icmpv6Types::RouterAdvert => {
                        let mac = eth_packet.get_source();
                        return Some((addr.into(), mac));
                    }
                    _ => {
                        debug!(
                            "skip non-NA/RA icmpv6 packet with type {:?}",
                            icmpv6_packet.get_icmpv6_type()
                        );
                    }
                }
            } else {
                debug!(
                    "skip non-icmpv6 packet with next header {:?}",
                    ipv6_packet.get_next_header()
                );
            }
        }
        _ => {
            debug!(
                "skip non-arp/ipv6 packet with ethertype {:?}",
                eth_packet.get_ethertype()
            );
        }
    }

    None
}

fn get_nmap_mac_prefixes() -> Result<HashMap<String, String>, PistolError> {
    let nmap_mac_prefixes_bytes = include_bytes!("./db/nmap-mac-prefixes.bin");
    let nmap_mac_prefixes: HashMap<String, String> = bitcode::deserialize(nmap_mac_prefixes_bytes)?;
    Ok(nmap_mac_prefixes)
}

#[derive(Debug, Clone)]
struct MacScanState {
    dst_addr: IpAddr,
    src_addr: Option<IpAddr>,
    retries: usize,
    data_recved: bool,
}

pub(crate) fn mac_scan(
    targets: &[MacScanTarget],
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<MacScans, PistolError> {
    let mut stream = PistolStream::new();
    stream.init(
        Some(String::from(
            "(arp and arp[6:2] = 2) or (icmp6 and ip6[40] = 136)",
        )),
        if_name,
    )?;

    let mut rets = MacScans::new(max_retries);
    let mut loop_states = LoopStates::default();

    let route_cache = get_route_cache()?;
    let neigh_cache = get_neighbor_cache()?;

    for t in targets {
        let dst_addr = t.dst_addr;
        let src_addr = t.src_addr;
        let dst_port = 0;
        let state = MacScanState {
            dst_addr,
            src_addr,
            retries: 0,
            data_recved: false,
        };
        loop_states.insert_ip_port(dst_addr, dst_port, state);
    }

    // Sometimes the same target may receive multiple mac responses,
    // so we use a Vec here to store the results of each target.
    let mut mac_scan_rets: HashMap<IpAddr, HashMap<MacAddr, usize>> = HashMap::new();
    let mut all_filters = Vec::new();
    loop {
        let mut all_done = true;
        let mut send_count = 0;
        for (_key, state) in &mut loop_states {
            if state.retries < max_retries && !state.data_recved && send_count < send_rate.value() {
                let dst_addr = state.dst_addr;
                match dst_addr {
                    IpAddr::V4(dst_ipv4) => {
                        debug!(
                            "arp scan packets to {}: #{}/{}",
                            dst_ipv4,
                            state.retries + 1,
                            max_retries
                        );
                        let (spp, filters) = get_arp_scan_buff(
                            dst_ipv4,
                            state.src_addr,
                            &route_cache,
                            &neigh_cache,
                        )?;
                        all_filters.extend(filters);

                        stream.send_packet(spp)?;

                        state.data_recved = false;
                        state.retries += 1;
                        all_done = false;
                        send_count += 1;
                    }
                    IpAddr::V6(dst_ipv6) => {
                        debug!(
                            "ndp_ns scan packets to {}: #{}/{}",
                            dst_ipv6,
                            state.retries + 1,
                            max_retries
                        );
                        // retry to send ndp_ns scan packet and recv response
                        let (spp, filters) = get_ndp_ns_scan_buff(
                            dst_ipv6,
                            state.src_addr,
                            &neigh_cache,
                            &route_cache,
                        )?;
                        all_filters.extend(filters);
                        stream.send_packet(spp)?;

                        state.data_recved = false;
                        state.retries += 1;
                        all_done = false;
                        send_count += 1;
                    }
                }
            }
        }

        if all_done {
            break;
        }

        let response = stream.recv_packet(timeout)?;
        for r in &response {
            for f in &all_filters {
                if f.check_fast(r) {
                    match parse_mac_scan_response(r) {
                        Some((addr, mac)) => {
                            for (_key, state) in &mut loop_states {
                                if state.dst_addr == addr {
                                    state.data_recved = true;
                                    let retries = state.retries;
                                    match mac_scan_rets.get_mut(&addr) {
                                        Some(v) => {
                                            if let Some(r) = v.get_mut(&mac) {
                                                *r = retries;
                                            } else {
                                                v.insert(mac, retries);
                                            }
                                        }
                                        None => {
                                            let mut map = HashMap::new();
                                            map.insert(mac, retries);
                                            mac_scan_rets.insert(addr, map);
                                        }
                                    }

                                    break;
                                }
                            }
                        }
                        None => (),
                    }
                }
            }
        }
    }

    let nmap_mac_prefixes = get_nmap_mac_prefixes()?;
    let mut mac_scan_reports = Vec::new();
    for (target_addr, v) in mac_scan_rets {
        for (target_mac, retries) in v {
            let mac_prefix = format!(
                "{:02X}{:02X}{:02X}",
                target_mac.0, target_mac.1, target_mac.2
            );
            // println!("{}", mac_prefix);
            let target_oui = match nmap_mac_prefixes.get(&mac_prefix) {
                Some(oui) => oui.to_owned(),
                None => String::from("unknown"),
            };

            let mr = MacReport {
                addr: target_addr,
                mac: Some(target_mac),
                oui: target_oui,
                retries,
            };
            mac_scan_reports.push(mr);
        }
    }
    rets.finish(mac_scan_reports);
    Ok(rets)
}

/// Remove connect and idle scan from here.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ScanMethod {
    Syn,
    Fin,
    Ack,
    Null,
    Xmas,
    Window,
    Maimon,
    Udp,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PortStatus {
    Open,
    Closed,
    Filtered,
    OpenOrFiltered,
    Unfiltered,
    Unreachable,
    ClosedOrFiltered,
    Error,
    // pistol new, for offline host
    Offline,
}

impl fmt::Display for PortStatus {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            PortStatus::Open => "open",
            PortStatus::Closed => "closed",
            PortStatus::Filtered => "filtered",
            PortStatus::OpenOrFiltered => "open_or_filtered",
            PortStatus::Unfiltered => "unfiltered",
            PortStatus::Unreachable => "unreachable",
            PortStatus::ClosedOrFiltered => "closed_or_filtered",
            PortStatus::Error => "error",
            PortStatus::Offline => "offline",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PortReport {
    pub addr: IpAddr,
    pub origin_addr: IpAddr,
    pub port: u16,
    pub status: PortStatus,
    pub cached: bool,
    pub retries: usize,
}

impl PortReport {
    pub fn is_open(&self) -> bool {
        self.status == PortStatus::Open
    }
}

#[derive(Debug, Clone)]
pub struct PortScans {
    /// Searching ip on arp cache or send arp (or ndp_ns) packet will cost some time,
    /// so we record the cost seconds of layer2 here.
    pub layer2_cost: Duration,
    /// The order of this Vec is the same as the order in which the data packets are received,
    /// the detection that receives the data first is in the front.
    pub port_reports: Vec<PortReport>,
    pub start_time: DateTime<Local>,
    pub finish_time: DateTime<Local>,
    pub max_retries: usize,
}

impl PortScans {
    pub fn as_str(&self, hide_closed: bool) -> String {
        let mut table = Table::new();
        table.add_row(Row::new(vec![
            Cell::new("Port Scans").style_spec("c").with_hspan(5),
        ]));

        table.add_row(row![c -> "id", c -> "addr", c -> "port", c-> "status", c -> "retries"]);

        // sorted the resutls
        let mut btm_addr: BTreeMap<IpAddr, BTreeMap<u16, PortReport>> = BTreeMap::new();
        for report in &self.port_reports {
            if report.status == PortStatus::Closed && hide_closed {
                continue;
            }
            if let Some(btm_port) = btm_addr.get_mut(&report.addr) {
                btm_port.insert(report.port, report.clone());
            } else {
                let mut btm_port = BTreeMap::new();
                btm_port.insert(report.port, report.clone());
                btm_addr.insert(report.addr, btm_port);
            }
        }

        let mut open_ports_num = 0;
        let mut i = 1;
        for (_addr, bt_port) in btm_addr {
            for (_port, report) in bt_port {
                match report.status {
                    PortStatus::Open => open_ports_num += 1,
                    _ => (),
                }
                let addr_str = format!("{}", report.origin_addr);
                let status_str = format!("{}", report.status);
                let retries_str = format!("{}", report.retries);
                table.add_row(
                    row![c -> i, c -> addr_str, c -> report.port, c -> status_str, c -> retries_str],
                );
                i += 1;
            }
        }

        let summary1 = format!(
            "start at {} then finish at {}, max_retries: {}",
            self.start_time.format("%Y-%m-%d %H:%M:%S"),
            self.finish_time.format("%Y-%m-%d %H:%M:%S"),
            self.max_retries,
        );
        let total_cost = self.finish_time - self.start_time;
        let total_cost_str = time_to_string(Duration::from_secs_f32(total_cost.as_seconds_f32()));
        let layer2_cost_str = time_to_string(self.layer2_cost);
        let summary2 = format!(
            "layer2 cost: {}, total cost: {}, open ports: {}",
            layer2_cost_str, total_cost_str, open_ports_num
        );
        let summary = format!("{}\n{}", summary1, summary2);
        table.add_row(Row::new(vec![Cell::new(&summary).with_hspan(5)]));

        table.to_string()
    }
}

impl fmt::Display for PortScans {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str(false))
    }
}

impl PortScans {
    pub(crate) fn new(max_retries: usize) -> Self {
        let now = Local::now();
        Self {
            layer2_cost: Duration::ZERO,
            port_reports: Vec::new(),
            start_time: now,
            finish_time: now,
            max_retries,
        }
    }
    pub(crate) fn finish(&mut self, port_reports: Vec<PortReport>) {
        self.finish_time = Local::now();
        self.port_reports = port_reports;
    }
}

fn build_scan_buff(
    dst_mac: MacAddr,
    dst_ipv4: Ipv4Addr,
    dst_port: u16,
    src_mac: MacAddr,
    src_ipv4: Ipv4Addr,
    src_port: u16,
    if_name: String,
    method: ScanMethod,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    // The connect scan and idle scan need to send more than one packets,
    // so we put them other functions instead of here.
    let ret = match method {
        ScanMethod::Syn => tcp::build_syn_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Fin => tcp::build_fin_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Ack => tcp::build_ack_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Null => tcp::build_null_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Xmas => tcp::build_xmas_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Window => tcp::build_window_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Maimon => tcp::build_maimon_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Udp => udp::build_udp_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port),
        ScanMethod::Test => tcp::build_test_packet(dst_ipv4, dst_port, src_ipv4, src_port),
    };

    let (buff, filters) = ret?;
    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: buff.clone(),
        eth_type: EtherTypes::Ipv4,
        if_name,
        retransmit: 1,
    };

    Ok((spp, filters))
}

fn build_scan_buff6(
    dst_mac: MacAddr,
    dst_ipv6: Ipv6Addr,
    dst_port: u16,
    src_mac: MacAddr,
    src_ipv6: Ipv6Addr,
    src_port: u16,
    if_name: String,
    method: ScanMethod,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    let ret = match method {
        ScanMethod::Syn => tcp6::build_syn_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Fin => tcp6::build_fin_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Ack => tcp6::build_ack_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Null => tcp6::build_null_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Xmas => tcp6::build_xmas_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Window => tcp6::send_window_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Maimon => {
            tcp6::build_maimon_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port)
        }
        ScanMethod::Udp => udp6::send_udp_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
        ScanMethod::Test => tcp6::build_syn_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port),
    };

    let (buff, filters) = ret?;
    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: buff.clone(),
        eth_type: EtherTypes::Ipv6,
        if_name: if_name.to_string(),
        retransmit: 1,
    };

    Ok((spp, filters))
}

fn parse_response(eth_response: &[u8], method: ScanMethod) -> Result<PortStatus, PistolError> {
    let parse_ipv4 = || -> Result<PortStatus, PistolError> {
        match method {
            ScanMethod::Syn => tcp::parse_syn_scan_response(eth_response),
            ScanMethod::Fin => tcp::parse_fin_scan_response(eth_response),
            ScanMethod::Ack => tcp::parse_ack_scan_response(eth_response),
            ScanMethod::Null => tcp::parse_null_scan_response(eth_response),
            ScanMethod::Xmas => tcp::parse_xmas_scan_response(eth_response),
            ScanMethod::Window => tcp::parse_window_scan_response(eth_response),
            ScanMethod::Maimon => tcp::parse_maimon_scan_response(eth_response),
            ScanMethod::Udp => udp::parse_udp_scan_response(eth_response),
            ScanMethod::Test => tcp::parse_syn_scan_response(eth_response),
        }
    };
    let parse_ipv6 = || -> Result<PortStatus, PistolError> {
        match method {
            ScanMethod::Syn => tcp6::parse_syn_scan_response(eth_response),
            ScanMethod::Fin => tcp6::parse_fin_scan_response(eth_response),
            ScanMethod::Ack => tcp6::parse_ack_scan_response(eth_response),
            ScanMethod::Null => tcp6::parse_null_scan_response(eth_response),
            ScanMethod::Xmas => tcp6::parse_xmas_scan_response(eth_response),
            ScanMethod::Window => tcp6::parse_window_scan_response(eth_response),
            ScanMethod::Maimon => tcp6::parse_maimon_scan_response(eth_response),
            ScanMethod::Udp => udp6::parse_udp_scan_response(eth_response),
            ScanMethod::Test => tcp6::parse_syn_scan_response(eth_response),
        }
    };
    match EthernetPacket::new(eth_response) {
        Some(eth_packet) => match eth_packet.get_ethertype() {
            EtherTypes::Ipv4 => parse_ipv4(),
            EtherTypes::Ipv6 => parse_ipv6(),
            _ => {
                debug!(
                    "skip non-ipv4/ipv6 packet with ethertype {:?}",
                    eth_packet.get_ethertype()
                );
                Err(PistolError::CanNotParseEthernetPacket)
            }
        },
        None => Err(PistolError::CanNotParseEthernetPacket),
    }
}

struct PortScanState {
    retries: usize,
    recved: bool,
    net_info: NetInfo,
    dst_port: u16,
    src_port: Option<u16>,
    cached: bool,
}

/// General scan function.
fn scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    method: ScanMethod,
    timeout: Duration,
    max_retries: usize,
    #[cfg(target_os = "linux")] filter: Option<BpfFilter>,
    #[cfg(not(target_os = "linux"))] filter: Option<String>,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    let mut stream = PistolStream::new();
    #[cfg(target_os = "linux")]
    stream.init_fast(filter, if_name)?;
    #[cfg(not(target_os = "linux"))]
    stream.init(filter, if_name)?;

    let mut port_scans = PortScans::new(max_retries);
    let mut reports = Vec::new();

    let mut loop_states = LoopStates::default();
    for st in scan_targets {
        let nt = st.net_info;
        if nt.is_valid {
            for dst_port in st.dst_ports {
                let cached = nt.is_cached;

                let state = PortScanState {
                    retries: 0,
                    recved: false,
                    net_info: nt.clone(),
                    dst_port,
                    src_port: st.src_port,
                    cached,
                };
                loop_states.insert_ip_port(nt.origin_dst_addr, dst_port, state);
            }
        }
    }

    debug!("start scan loop with {} targets", loop_states.len());

    let mut all_filters = Vec::new();
    loop {
        let mut all_done = true;
        let mut send_count = 0;
        for (_key, state) in &mut loop_states {
            let net_info = &state.net_info;
            let dst_mac = net_info.inferred_dst_mac;
            let src_mac = net_info.inferred_src_mac;
            let dst_addr = net_info.inferred_dst_addr;
            let src_addr = net_info.inferred_src_addr;

            let dst_port = state.dst_port;
            let src_port = match state.src_port {
                Some(s) => s,
                None => random_port(),
            };

            match dst_addr {
                IpAddr::V4(dst_ipv4) => {
                    let src_ipv4 = match src_addr {
                        IpAddr::V4(s) => s,
                        _ => {
                            // When dst is ipv4, the src must be ipv4 too.
                            return Err(PistolError::AttackAddressNotMatch { addr: src_addr });
                        }
                    };

                    if state.retries < max_retries
                        && !state.recved
                        && send_count < send_rate.value()
                    {
                        let if_name = net_info.inferred_interface.name.clone();
                        let (spp, filters) = build_scan_buff(
                            dst_mac, dst_ipv4, dst_port, src_mac, src_ipv4, src_port, if_name,
                            method,
                        )?;
                        all_filters.extend(filters);
                        #[cfg(target_os = "linux")]
                        stream.send_packet_fast(spp)?;
                        #[cfg(not(target_os = "linux"))]
                        stream.send_packet(spp)?;

                        state.retries += 1;
                        all_done = false;
                        send_count += 1;
                    }
                }
                IpAddr::V6(dst_ipv6) => {
                    let src_ipv6 = match src_addr {
                        IpAddr::V6(s) => s,
                        _ => {
                            return Err(PistolError::AttackAddressNotMatch { addr: src_addr });
                        }
                    };
                    if state.retries < max_retries
                        && !state.recved
                        && send_count < send_rate.value()
                    {
                        let if_name = net_info.inferred_interface.name.clone();
                        let (spp, filters) = build_scan_buff6(
                            dst_mac, dst_ipv6, dst_port, src_mac, src_ipv6, src_port, if_name,
                            method,
                        )?;
                        all_filters.extend(filters);
                        #[cfg(target_os = "linux")]
                        stream.send_packet_fast(spp)?;
                        #[cfg(not(target_os = "linux"))]
                        stream.send_packet(spp)?;

                        state.retries += 1;
                        all_done = false;
                        send_count += 1;
                    }
                }
            }
        }

        if all_done {
            break;
        }

        let recv_start_time = Instant::now();
        let response = stream.recv_packet(timeout)?;
        debug!(
            "recv {} packet cost: {:.3}s",
            response.len(),
            recv_start_time.elapsed().as_secs_f32()
        );

        let filter_start_time = Instant::now();
        let mut filter_l3_hm: HashMap<u64, Vec<Arc<PacketFilter>>> = HashMap::new();
        for f in &all_filters {
            let l3_key = f.gen_l3_hash();
            match filter_l3_hm.get_mut(&l3_key) {
                Some(value) => {
                    value.push(f.clone());
                }
                None => {
                    let value = vec![f.clone()];
                    filter_l3_hm.insert(l3_key, value);
                }
            }
        }
        let mut filter_l4_hm: HashMap<u64, Vec<Arc<PacketFilter>>> = HashMap::new();
        for f in &all_filters {
            let l4_key = f.gen_l4_hash();
            match filter_l4_hm.get_mut(&l4_key) {
                Some(value) => {
                    value.push(f.clone());
                }
                None => {
                    let value = vec![f.clone()];
                    filter_l4_hm.insert(l4_key, value);
                }
            }
        }

        debug!(
            "filter hm cost: {:.3}s",
            filter_start_time.elapsed().as_secs_f32()
        );

        let mut missed_packets = Vec::new();
        let mut match_count = 0;
        let match_start_time = Instant::now();
        for r in &response {
            // TCP and UDP scans will only return TCP and UDP response, or ICMP response.
            // So here we quickly check the source address and destination address.
            // let l3_hash = l3_hash(r);
            let l4_tcp_udp_hash = l4_tcp_udp_hash(r, true);
            // let l4_icmp_hash = l4_icmp_hash(r);
            match filter_l4_hm.get(&l4_tcp_udp_hash) {
                Some(fs) => {
                    for f in fs {
                        if f.check_fast(r) {
                            match &(**f) {
                                PacketFilter::Layer4FilterTcpUdp(ft) => {
                                    if let Some((addr, port)) = ft.get_ip_and_port() {
                                        if let Some(state) = loop_states.get_ip_port_mut(addr, port)
                                        {
                                            match_count += 1;

                                            state.recved = true;
                                            let net_info = &state.net_info;
                                            let retries = state.retries;
                                            let addr = net_info.inferred_dst_addr;
                                            let origin_addr = net_info.origin_dst_addr;
                                            let port = state.dst_port;
                                            let cached = state.cached;

                                            let port_status = parse_response(r, method)?;
                                            let report = PortReport {
                                                addr,
                                                origin_addr,
                                                port,
                                                status: port_status,
                                                cached,
                                                retries,
                                            };
                                            reports.push(report);
                                            break;
                                        }
                                    }
                                }
                                PacketFilter::Layer4FilterIcmp(fi) => {
                                    if let Some(addr) = fi.get_ip() {
                                        if let Some(state) = loop_states.get_ip_mut(addr) {
                                            state.recved = true;

                                            let net_info = &state.net_info;
                                            let retries = state.retries;
                                            let addr = net_info.inferred_dst_addr;
                                            let origin_addr = net_info.origin_dst_addr;
                                            let port = state.dst_port;
                                            let cached = state.cached;

                                            let port_status = PortStatus::Unreachable;
                                            let report = PortReport {
                                                addr,
                                                origin_addr,
                                                port,
                                                status: port_status,
                                                cached,
                                                retries,
                                            };
                                            reports.push(report);
                                        }
                                    }
                                }
                                PacketFilter::Layer4FilterIcmpv6(fi6) => {
                                    if let Some(addr) = fi6.get_ip() {
                                        if let Some(state) = loop_states.get_ip_mut(addr) {
                                            state.recved = true;

                                            let net_info = &state.net_info;
                                            let retries = state.retries;
                                            let addr = net_info.inferred_dst_addr;
                                            let origin_addr = net_info.origin_dst_addr;
                                            let port = state.dst_port;
                                            let cached = state.cached;

                                            let port_status = PortStatus::Unreachable;
                                            let report = PortReport {
                                                addr,
                                                origin_addr,
                                                port,
                                                status: port_status,
                                                cached,
                                                retries,
                                            };
                                            reports.push(report);
                                        }
                                    }
                                }
                                _ => (),
                            }
                            break;
                        }
                    }
                }
                None => missed_packets.push(r.clone()),
            }
        }

        debug!(
            "send {}, matched {}, missed: {}, cost: {:.3}s",
            send_count,
            match_count,
            missed_packets.len(),
            match_start_time.elapsed().as_secs_f32()
        );

        /*
        let mut match_count = 0;
        for r in &response {
            for f in &all_filters {
                if f.check_fast(r) {
                    if let Some((addr, port)) = f.get_xxp_ip_port() {
                        if let Some(state) = loop_states.get_ip_port_mut(addr, port) {
                            match_count += 1;

                            state.recved = true;
                            let net_info = &state.net_info;
                            let retries = state.retries;
                            let addr = net_info.inferred_dst_addr;
                            let origin_addr = net_info.origin_dst_addr;
                            let port = state.dst_port;
                            let cached = state.cached;

                            let port_status = parse_response(r, method)?;
                            let report = PortReport {
                                addr,
                                origin_addr,
                                port,
                                status: port_status,
                                cached,
                                retries,
                            };
                            reports.push(report);
                            break;
                        }
                    } else if let Some(addr) = f.get_icmp_ip() {
                        if let Some(state) = loop_states.get_ip_mut(addr) {
                            state.recved = true;

                            let net_info = &state.net_info;
                            let retries = state.retries;
                            let addr = net_info.inferred_dst_addr;
                            let origin_addr = net_info.origin_dst_addr;
                            let port = state.dst_port;
                            let cached = state.cached;

                            let port_status = PortStatus::Unreachable;
                            let report = PortReport {
                                addr,
                                origin_addr,
                                port,
                                status: port_status,
                                cached,
                                retries,
                            };
                            reports.push(report);
                        }
                    }
                    break;
                }
            }
        }

        debug!(
            "send {}, matched {}, cost: {:.3}s",
            send_count,
            match_count,
            match_start_time.elapsed().as_secs_f32()
        );
        */
    }
    port_scans.finish(reports);
    Ok(port_scans)
}

#[cfg(not(target_os = "linux"))]
const TCP_SYN_ACK_BOTH_FILTER: &str =
    "(tcp and ((tcp[tcpflags] & (tcp-syn|tcp-ack)) == (tcp-syn|tcp-ack)))";
#[cfg(not(target_os = "linux"))]
const TCP_RST_FILTER: &str = "(tcp and ((tcp[tcpflags] & tcp-rst) != 0))";
#[cfg(not(target_os = "linux"))]
const ICMP_UNREACH_FILTER: &str = "(icmp and icmp[icmptype] == 3)";
#[cfg(not(target_os = "linux"))]
const ICMP6_UNREACH_FILTER: &str = "(icmp6 and icmp6[icmp6type] == 1)";
#[cfg(not(target_os = "linux"))]
const UDP_FILTER: &str = "udp";

pub(crate) fn tcp_send_test(
    scan_target: PortScanTargetWithNetInfo,
    if_name: &str,
    timeout: Duration,
    send_count: usize,
    use_netring: bool,
) -> Result<(), PistolError> {
    let dst_addr = scan_target.net_info.inferred_dst_addr;

    let mut stream = PistolStream::new();
    if use_netring {
        // send with netring, recv with pcapture
        let filter = Some(BpfFilterBuilder::new().src_host(dst_addr).build()?);
        stream.init_fast(filter, if_name)?;
    } else {
        // libpnet version
        // let filter = Some(format!(
        //     "src host {dst_addr} and ({TCP_SYN_ACK_BOTH_FILTER} or {TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER})"
        // ));
        let filter = Some(format!("src host {dst_addr}"));
        stream.init(filter, if_name)?;
    }

    let scan_target = scan_target.clone();

    let nt = scan_target.net_info;
    // There should be only one target port when run send rate test.

    let dst_mac = nt.inferred_dst_mac;
    let src_mac = nt.inferred_src_mac;
    let dst_addr = nt.inferred_dst_addr;
    let src_addr = nt.inferred_src_addr;
    let if_name = nt.inferred_interface.name;

    let start_time = Instant::now();
    let mut all_filters = Vec::new();
    let method = ScanMethod::Test;
    for i in 0..send_count {
        match dst_addr {
            IpAddr::V4(dst_ipv4) => {
                let src_ipv4 = match src_addr {
                    IpAddr::V4(s) => s,
                    _ => {
                        // When dst is ipv4, the src must be ipv4 too.
                        return Err(PistolError::AttackAddressNotMatch { addr: src_addr });
                    }
                };

                let if_name = if_name.clone();
                let src_port = match scan_target.src_port {
                    Some(s) => s,
                    None => random_port(),
                };

                // avoid u16 overflow
                let i = if i > 65513 {
                    (i % 65535) as u16
                } else {
                    i as u16
                };
                let dst_port = 22 + i;

                let (spp, filters) = build_scan_buff(
                    dst_mac, dst_ipv4, dst_port, src_mac, src_ipv4, src_port, if_name, method,
                )?;
                all_filters.extend(filters);

                let spp = spp.clone();
                if use_netring {
                    stream.send_packet_fast(spp)?;
                } else {
                    stream.send_packet(spp)?;
                }
                // Manual sleep time, the data is sent too fast.
                // We let this program send it all out.
                // thread::sleep(Duration::from_nanos(800_000));
            }
            IpAddr::V6(dst_ipv6) => {
                let src_ipv6 = match src_addr {
                    IpAddr::V6(s) => s,
                    _ => {
                        return Err(PistolError::AttackAddressNotMatch { addr: src_addr });
                    }
                };

                let if_name = if_name.clone();
                let src_port = match scan_target.src_port {
                    Some(s) => s,
                    None => random_port(),
                };

                // avoid u16 overflow
                let i = if i > 65513 {
                    (i % 65535) as u16
                } else {
                    i as u16
                };
                let dst_port = 22 + i;

                let (spp, filters) = build_scan_buff6(
                    dst_mac, dst_ipv6, dst_port, src_mac, src_ipv6, src_port, if_name, method,
                )?;
                all_filters.extend(filters);

                let spp = spp.clone();
                if use_netring {
                    stream.send_packet_fast(spp)?;
                } else {
                    stream.send_packet(spp)?;
                }
                // thread::sleep(Duration::from_nanos(send_interval_nanos));
            }
        }
    }

    let cost_f64 = start_time.elapsed().as_secs_f64();
    debug!("send test packets total cost: {:.3}s", cost_f64,);

    let response = stream.recv_packet(timeout)?;

    let mut matched_packet_num = 0;
    for r in &response {
        for f in &all_filters {
            if f.check_fast(r) {
                matched_packet_num += 1;
                break;
            }
        }
    }

    debug!("window: {}, recved: {}", send_count, matched_packet_num);

    Ok(())
}

pub(crate) fn tcp_syn_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_SYN_ACK_BOTH_FILTER} or {TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Syn,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_fin_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Fin,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_ack_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Ack,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_null_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Null,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_xmas_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Xmas,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_window_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Window,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_maimon_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{TCP_RST_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Maimon,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

pub(crate) fn tcp_connect_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    timeout: Duration,
    max_retries: usize,
    _send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    let mut port_scans = PortScans::new(max_retries);
    let reports = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    for st in &scan_targets {
        let ni = &st.net_info;
        let dst_addr = ni.origin_dst_addr;
        let dst_ports = st.dst_ports.clone();
        let addr_origin = ni.origin_dst_addr;
        let cached = false;
        for dst_port in dst_ports {
            let reports = reports.clone();
            let h = thread::spawn(move || {
                for retries in 0..max_retries {
                    let ret = tcp::send_connect_scan_packet(dst_addr, dst_port, timeout);
                    match ret {
                        Ok(port_status) => {
                            if port_status == PortStatus::Open || retries == max_retries - 1 {
                                let report = PortReport {
                                    addr: dst_addr,
                                    origin_addr: addr_origin,
                                    port: dst_port,
                                    status: port_status,
                                    cached,
                                    retries: retries + 1,
                                };

                                if let Ok(mut reports) = reports.lock() {
                                    (*reports).push(report);
                                }
                                break;
                            }
                        }
                        Err(_e) => {
                            if retries == max_retries - 1 {
                                let port_status = PortStatus::Error;
                                let report = PortReport {
                                    addr: dst_addr,
                                    origin_addr: addr_origin,
                                    port: dst_port,
                                    status: port_status,
                                    cached,
                                    retries: retries + 1,
                                };

                                if let Ok(mut reports) = reports.lock() {
                                    (*reports).push(report);
                                }
                            }
                        }
                    }
                }
            });
            handles.push(h);
        }
    }

    for h in handles {
        if let Err(e) = h.join() {
            error!("tcp connect scan thread join error: {:?}", e);
        }
    }

    let reports = reports
        .lock()
        .map_err(|e| PistolError::LockVarFailed { e: e.to_string() })?;
    port_scans.finish((*reports).clone());
    Ok(port_scans)
}

pub(crate) fn udp_scan(
    scan_targets: Vec<PortScanTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<PortScans, PistolError> {
    #[cfg(target_os = "linux")]
    let filter = None;
    #[cfg(not(target_os = "linux"))]
    let filter = Some(format!(
        "{UDP_FILTER} or {ICMP_UNREACH_FILTER} or {ICMP6_UNREACH_FILTER}"
    ));
    scan(
        scan_targets,
        if_name,
        ScanMethod::Udp,
        timeout,
        max_retries,
        filter,
        send_rate,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;
    use std::fs;
    fn parse_nmap_mac_prefixes<'a>() -> Result<HashMap<&'a str, &'a str>, PistolError> {
        let db_file = include_str!("./db/nmap-mac-prefixes");
        let mut lines = Vec::new();
        for line in db_file.lines() {
            lines.push(line);
        }

        let re = Regex::new(r"^(?P<prefix>[0-9A-F]+)\s(?P<oui>.+)")?;

        let mut ret = HashMap::new();
        for line in lines {
            if line.starts_with("#") {
                continue;
            }
            match re.captures(line) {
                Some(caps) => {
                    let prefix = caps.name("prefix").map_or("", |m| m.as_str());
                    let oui = caps.name("oui").map_or("", |m| m.as_str());

                    ret.insert(prefix, oui);
                }
                None => {
                    println!("nmap mac prefixes line: [{}] no match", line);
                }
            }
        }
        Ok(ret)
    }
    #[test]
    fn write_and_load_nmap_mac_prefixes() {
        let nmap_mac_prefixes_bin_path: &str = "./db/nmap-mac-prefixes";

        let parse_start = Instant::now();
        let st = parse_nmap_mac_prefixes().unwrap();
        // parse nmap-mac-prefixes: 0.27s
        println!(
            "parse nmap-mac-prefixes: {:.2}s",
            parse_start.elapsed().as_secs_f32()
        );
        let st_bytes = bitcode::serialize(&st).unwrap();
        fs::write(nmap_mac_prefixes_bin_path, st_bytes).unwrap();

        let load_start = Instant::now();
        match fs::read(nmap_mac_prefixes_bin_path) {
            Ok(bytes) => {
                let st_a: HashMap<String, String> = match bitcode::deserialize(&bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        debug!("failed to parse network cache from file: {}, delete it", e);
                        HashMap::new()
                    }
                };
                // lost cost: 0.03s, len: 49058
                println!(
                    "lost cost: {:.2}s, len: {}",
                    load_start.elapsed().as_secs_f32(),
                    st_a.len(),
                );
            }
            Err(e) => {
                error!("failed to read nmap-mac-prefixes.bin from file: {}", e);
            }
        };
    }
}
