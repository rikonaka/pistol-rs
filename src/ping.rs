use chrono::DateTime;
use chrono::Local;
use pnet::datalink::MacAddr;
use pnet::packet::Packet;
use pnet::packet::ethernet::EtherTypes;
use pnet::packet::ethernet::EthernetPacket;
use pnet::packet::ipv4::Ipv4Packet;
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
use std::time::Duration;
use std::time::Instant;
use tracing::debug;
use tracing::warn;

pub mod icmp;
pub mod icmpv6;

use crate::LoopStates;
use crate::NetInfo;
use crate::PingTargetWithNetInfo;
use crate::PistolStream;
use crate::SendPacketParam;
use crate::SendRate;
use crate::error::PistolError;
use crate::layer::PacketFilter;
use crate::layer::l4_icmp_hash;
use crate::layer::l4_icmpv6_hash;
use crate::layer::l4_tcp_udp_hash;
use crate::scan::PortStatus;
use crate::scan::tcp;
use crate::scan::tcp6;
use crate::scan::udp;
use crate::scan::udp6;
use crate::utils::random_port;
use crate::utils::time_to_string;

const SYN_PING_DEFAULT_PORT: u16 = 80;
const ACK_PING_DEFAULT_PORT: u16 = 80;
const UDP_PING_DEFAULT_PORT: u16 = 125;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PingStatus {
    Up,
    Down,
    Error,
}

impl fmt::Display for PingStatus {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            PingStatus::Up => "up",
            PingStatus::Down => "down",
            PingStatus::Error => "error",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PingReport {
    /// The target address of this ping report.
    pub addr: IpAddr,
    pub original_addr: IpAddr,
    /// The target address of this ping report.
    /// If it is 0, it indicates a method like icmp that does not require a port.
    pub port: u16,
    /// The status of this ping report. If the status is `Up`, it means the target host is considered alive.
    pub status: PingStatus,
    /// The retries times of this ping report. If the status is `Up`, it means at least one of the retries is successful.
    pub retries: usize,
    /// Whether this ping report is from cache. If `true`, it means this target's mac address is from cache.
    pub cached: bool,
}

impl PingReport {
    pub fn is_up(&self) -> bool {
        self.status == PingStatus::Up
    }
}

#[derive(Debug, Clone)]
pub struct HostPings {
    /// Searching ip on arp cache or send arp (or ndp_ns) packet will cost some time,
    /// so we record the cost seconds of layer2 here.
    pub layer2_cost: Duration,
    pub ping_reports: Vec<PingReport>,
    pub start_time: DateTime<Local>,
    pub finish_time: DateTime<Local>,
    pub max_retries: usize,
    pub method: PingMethod,
}

impl HostPings {
    pub fn as_str(&self, ignore_offline: bool) -> String {
        let total_cost = self.finish_time - self.start_time;

        let mut table = Table::new();
        table.add_row(Row::new(vec![
            Cell::new(&format!("Pings ({})", self.method))
                .style_spec("c")
                .with_hspan(5),
        ]));

        table.add_row(row![
            c -> "id",
            c -> "addr",
            c -> "port",
            c -> "status",
            c -> "retries",
        ]);

        // sorted
        let mut btm_addr: BTreeMap<IpAddr, PingReport> = BTreeMap::new();
        for report in &self.ping_reports {
            btm_addr.insert(report.addr, report.clone());
        }

        let mut alive_hosts = 0;
        let mut i = 1;
        for (_addr, report) in btm_addr {
            match report.status {
                PingStatus::Up => alive_hosts += 1,
                PingStatus::Down => {
                    if ignore_offline {
                        continue;
                    }
                }
                _ => (),
            }
            let addr_str = format!("{}", report.original_addr);
            let port_str = if report.port != 0 {
                format!("{}", report.port)
            } else {
                String::from("-")
            };
            let status_str = format!("{}", report.status);
            let retries_str = format!("{}", report.retries);
            table.add_row(
                row![c -> i, c -> addr_str, c-> port_str, c -> status_str, c -> retries_str],
            );
            i += 1;
        }

        // let help_info = "NOTE:\nThe target host is considered alive\nas long as one of the packets returns\na result that is considered to be alive.";
        // table.add_row(Row::new(vec![Cell::new(&help_info).with_hspan(4)]));

        let summary1 = format!(
            "start at: {}\nfinish at: {}\nmax_retries: {}",
            self.start_time.format("%Y-%m-%d %H:%M:%S"),
            self.finish_time.format("%Y-%m-%d %H:%M:%S"),
            self.max_retries,
        );
        let layer2_cost_str = time_to_string(self.layer2_cost);
        let total_cost_str = time_to_string(total_cost.to_std().unwrap_or(Duration::ZERO));
        let summary2 = format!(
            "layer2 cost: {}\ntotal cost: {}\nalive hosts: {}",
            layer2_cost_str, total_cost_str, alive_hosts,
        );
        let summary = format!("{}\n{}", summary1, summary2);
        table.add_row(Row::new(vec![Cell::new(&summary).with_hspan(5)]));
        table.to_string()
    }
}

impl fmt::Display for HostPings {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str(true))
    }
}

impl HostPings {
    pub(crate) fn new(max_retries: usize, method: PingMethod) -> HostPings {
        HostPings {
            layer2_cost: Duration::ZERO,
            ping_reports: Vec::new(),
            start_time: Local::now(),
            finish_time: Local::now(),
            max_retries,
            method,
        }
    }
    pub(crate) fn finish(&mut self, ping_reports: Vec<PingReport>) {
        self.finish_time = Local::now();
        self.ping_reports = ping_reports;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PingMethod {
    Syn,
    Ack,
    Udp,
    IcmpEcho,
    IcmpTimeStamp,
    IcmpAddressMask,
    Icmpv6Echo,
}
impl fmt::Display for PingMethod {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            PingMethod::Syn => "TCP SYN",
            PingMethod::Ack => "TCP ACK",
            PingMethod::Udp => "UDP",
            PingMethod::IcmpEcho => "ICMP ECHO",
            PingMethod::IcmpTimeStamp => "ICMP TIME STAMP",
            PingMethod::IcmpAddressMask => "ICMP ADDRESS MASK",
            PingMethod::Icmpv6Echo => "ICMPv6 ECHO",
        };
        write!(f, "{}", s)
    }
}

fn build_ping_buff(
    dst_mac: MacAddr,
    dst_ipv4: Ipv4Addr,
    dst_port: Option<u16>,
    src_mac: MacAddr,
    src_ipv4: Ipv4Addr,
    src_port: u16,
    if_name: String,
    method: PingMethod,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    let build_now = || -> Result<(Arc<[u8]>, Vec<Arc<PacketFilter>>), PistolError> {
        match method {
            PingMethod::Syn => {
                let dst_port = match dst_port {
                    Some(p) => p,
                    None => SYN_PING_DEFAULT_PORT,
                };
                let (buff, filters) =
                    tcp::build_syn_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port)?;
                Ok((buff, filters))
            }
            PingMethod::Ack => {
                let dst_port = match dst_port {
                    Some(p) => p,
                    None => ACK_PING_DEFAULT_PORT,
                };
                let (buff, filters) =
                    tcp::build_ack_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port)?;
                Ok((buff, filters))
            }
            PingMethod::Udp => {
                let dst_port = match dst_port {
                    Some(p) => p,
                    None => UDP_PING_DEFAULT_PORT,
                };
                let (buff, filters) =
                    udp::build_udp_scan_packet(dst_ipv4, dst_port, src_ipv4, src_port)?;
                Ok((buff, filters))
            }
            PingMethod::IcmpEcho => {
                let (buff, filters) = icmp::build_icmp_echo_packet(dst_ipv4, src_ipv4)?;
                Ok((buff, filters))
            }
            PingMethod::IcmpTimeStamp => {
                let (buff, filters) = icmp::build_icmp_timestamp_packet(dst_ipv4, src_ipv4)?;
                Ok((buff, filters))
            }
            PingMethod::IcmpAddressMask => {
                let (buff, filters) = icmp::build_icmp_address_mask_packet(dst_ipv4, src_ipv4)?;
                Ok((buff, filters))
            }
            PingMethod::Icmpv6Echo => {
                return Err(PistolError::PingDetectionMethodError {
                    target: dst_ipv4.into(),
                    method: String::from("icmpv6"),
                });
            }
        }
    };

    let (buff, filters) = build_now()?;

    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: buff,
        ethernet_type: EtherTypes::Ipv4,
        if_name,
        retransmit: 1,
    };

    Ok((spp, filters))
}

fn build_ping_buff6(
    dst_mac: MacAddr,
    dst_ipv6: Ipv6Addr,
    dst_port: Option<u16>,
    src_mac: MacAddr,
    src_ipv6: Ipv6Addr,
    src_port: u16,
    if_name: String,
    method: PingMethod,
) -> Result<(SendPacketParam, Vec<Arc<PacketFilter>>), PistolError> {
    let build_now = || -> Result<(Arc<[u8]>, Vec<Arc<PacketFilter>>), PistolError> {
        match method {
            PingMethod::Syn => {
                let dst_port = match dst_port {
                    Some(p) => p,
                    None => SYN_PING_DEFAULT_PORT,
                };
                let (buff, filters) =
                    tcp6::build_syn_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port)?;
                Ok((buff, filters))
            }
            PingMethod::Ack => {
                let dst_port = match dst_port {
                    Some(p) => p,
                    None => ACK_PING_DEFAULT_PORT,
                };
                let (buff, filters) =
                    tcp6::build_ack_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port)?;
                Ok((buff, filters))
            }
            PingMethod::Udp => {
                let dst_port = match dst_port {
                    Some(p) => p,
                    None => UDP_PING_DEFAULT_PORT,
                };
                let (buff, filters) =
                    udp6::send_udp_scan_packet(dst_ipv6, dst_port, src_ipv6, src_port)?;
                Ok((buff, filters))
            }
            PingMethod::IcmpEcho | PingMethod::IcmpTimeStamp | PingMethod::IcmpAddressMask => {
                warn!(
                    "run IcmpEcho/IcmpTimeStamp/IcmpAddressMask as Icmpv6Echo ping method on ipv6 target"
                );
                return Err(PistolError::PingDetectionMethodError {
                    target: dst_ipv6.into(),
                    method: String::from("icmp"),
                });
            }
            PingMethod::Icmpv6Echo => {
                let (buff, filters) = icmpv6::send_icmpv6_ping_packet(dst_ipv6, src_ipv6)?;
                Ok((buff, filters))
            }
        }
    };

    let (buff, filters) = build_now()?;

    let spp = SendPacketParam {
        dst_mac,
        src_mac,
        l3_payload: buff,
        ethernet_type: EtherTypes::Ipv4,
        if_name,
        retransmit: 1,
    };

    Ok((spp, filters))
}

fn parse_response(eth_response: &[u8], method: PingMethod) -> Result<PingStatus, PistolError> {
    let parse_ipv4 = |src_ipv4: Ipv4Addr| -> Result<PingStatus, PistolError> {
        match method {
            PingMethod::Syn => {
                let port_status = tcp::parse_syn_scan_response(eth_response)?;
                let ping_status = match port_status {
                    PortStatus::Open => PingStatus::Up,
                    _ => PingStatus::Down,
                };
                Ok(ping_status)
            }
            PingMethod::Ack => {
                let port_status = tcp::parse_ack_scan_response(eth_response)?;
                let ping_status = match port_status {
                    PortStatus::Unfiltered => PingStatus::Up,
                    _ => PingStatus::Down,
                };
                Ok(ping_status)
            }
            PingMethod::Udp => {
                let port_status = udp::parse_udp_scan_response(eth_response)?;
                let ping_status = match port_status {
                    PortStatus::Open => PingStatus::Up,
                    // PortStatus::OpenOrFiltered => PingStatus::Up,
                    _ => PingStatus::Down,
                };
                Ok(ping_status)
            }
            PingMethod::IcmpEcho => {
                let ping_status = icmp::parse_icmp_echo_response(eth_response)?;
                Ok(ping_status)
            }
            PingMethod::IcmpTimeStamp => {
                let ping_status = icmp::parse_icmp_timestamp_response(eth_response)?;
                Ok(ping_status)
            }
            PingMethod::IcmpAddressMask => {
                let ping_status = icmp::parse_icmp_address_mask_response(eth_response)?;
                Ok(ping_status)
            }
            PingMethod::Icmpv6Echo => Err(PistolError::PingDetectionMethodError {
                target: src_ipv4.into(),
                method: String::from("icmpv6"),
            }),
        }
    };
    let parse_ipv6 = |src_ipv6: Ipv6Addr| -> Result<PingStatus, PistolError> {
        match method {
            PingMethod::Syn => {
                let port_status = tcp6::parse_syn_scan_response(eth_response)?;
                let ping_status = match port_status {
                    PortStatus::Open => PingStatus::Up,
                    _ => PingStatus::Down,
                };
                Ok(ping_status)
            }
            PingMethod::Ack => {
                let port_status = tcp6::parse_ack_scan_response(eth_response)?;
                let ping_status = match port_status {
                    PortStatus::Unfiltered => PingStatus::Up,
                    _ => PingStatus::Down,
                };
                Ok(ping_status)
            }
            PingMethod::Udp => {
                let port_status = udp6::parse_udp_scan_response(eth_response)?;
                let ping_status = match port_status {
                    PortStatus::Open => PingStatus::Up,
                    PortStatus::OpenOrFiltered => PingStatus::Up,
                    _ => PingStatus::Down,
                };
                Ok(ping_status)
            }
            PingMethod::IcmpEcho | PingMethod::IcmpTimeStamp | PingMethod::IcmpAddressMask => {
                warn!(
                    "run IcmpEcho/IcmpTimeStamp/IcmpAddressMask as Icmpv6Echo ping method on ipv6 target"
                );
                return Err(PistolError::PingDetectionMethodError {
                    target: src_ipv6.into(),
                    method: String::from("icmp"),
                });
            }
            PingMethod::Icmpv6Echo => {
                let ping_status = icmpv6::parse_icmpv6_ping_response(eth_response)?;
                Ok(ping_status)
            }
        }
    };

    match EthernetPacket::new(&eth_response) {
        Some(eth_packet) => match eth_packet.get_ethertype() {
            EtherTypes::Ipv4 => match Ipv4Packet::new(eth_packet.payload()) {
                Some(ip_packet) => {
                    let src_ipv4 = ip_packet.get_source();
                    return parse_ipv4(src_ipv4);
                }
                None => (),
            },
            EtherTypes::Ipv6 => match Ipv6Packet::new(eth_packet.payload()) {
                Some(ip_packet) => {
                    let src_ipv6 = ip_packet.get_source();
                    return parse_ipv6(src_ipv6);
                }
                None => (),
            },
            _ => (),
        },
        None => (),
    }

    Err(PistolError::PingParseResponseError)
}

#[derive(Debug, Clone)]
struct PingState {
    retries: usize,
    data_recved: bool,
    net_info: NetInfo,
    dst_port: u16,
    src_port: Option<u16>,
}

fn ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    method: PingMethod,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    let mut stream = PistolStream::new();
    #[cfg(target_os = "linux")]
    stream.init_fast(None, if_name)?;
    #[cfg(not(target_os = "linux"))]
    stream.init(Some(String::from("tcp or udp or icmp or icmp6")), if_name)?;

    let mut pistol_pings = HostPings::new(max_retries, method);
    let mut reports = Vec::new();

    let mut loop_states = LoopStates::default();
    for pt in ping_targets {
        let ni = pt.net_info;
        if ni.is_valid {
            let state = PingState {
                retries: 0,
                data_recved: false,
                net_info: ni.clone(),
                dst_port: pt.dst_port,
                src_port: pt.src_port,
            };
            if pt.dst_port == 0 {
                loop_states.insert_ip(ni.inferred_dst_addr, state);
            } else {
                loop_states.insert_ip_port(ni.inferred_dst_addr, pt.dst_port, state);
            }
        }
    }

    let no_port_vec = vec![
        PingMethod::IcmpEcho,
        PingMethod::IcmpTimeStamp,
        PingMethod::Icmpv6Echo,
    ];

    loop {
        let mut all_done = true;
        let mut all_filters = Vec::new();
        let mut send_count = 0;
        for (_key, state) in &mut loop_states {
            let ni = state.net_info.clone();
            let dst_mac = ni.inferred_dst_mac;
            let src_mac = ni.inferred_src_mac;
            let dst_addr = ni.inferred_dst_addr;
            let src_addr = ni.inferred_src_addr;

            let dst_port = state.dst_port;
            let src_port = state.src_port;
            let if_name = ni.inferred_interface.name.clone();

            match dst_addr {
                IpAddr::V4(dst_ipv4) => {
                    let src_port = match src_port {
                        Some(p) => p,
                        None => random_port(),
                    };

                    let src_ipv4 = match src_addr {
                        IpAddr::V4(src) => src,
                        _ => {
                            return Err(PistolError::AttackAddressNotMatch { addr: src_addr });
                        }
                    };

                    let dst_port = if no_port_vec.contains(&method) {
                        None
                    } else {
                        Some(dst_port)
                    };

                    if state.retries < max_retries
                        && !state.data_recved
                        && send_count <= send_rate.value()
                    {
                        let (spp, filters) = build_ping_buff(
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
                        IpAddr::V6(src) => src,
                        _ => {
                            return Err(PistolError::AttackAddressNotMatch { addr: src_addr });
                        }
                    };
                    let src_port = match src_port {
                        Some(p) => p,
                        None => random_port(),
                    };

                    let dst_port = if !no_port_vec.contains(&method) {
                        Some(dst_port)
                    } else {
                        None
                    };

                    let dst_port =
                        if method != PingMethod::IcmpEcho && method != PingMethod::Icmpv6Echo {
                            dst_port
                        } else {
                            None
                        };

                    if state.retries < max_retries
                        && !state.data_recved
                        && send_count <= send_rate.value()
                    {
                        let (spp, filters) = build_ping_buff6(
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

        let response = stream.recv_packet(timeout)?;
        let response_len = response.len();
        debug!("response get {}", response_len);

        let mut filter_l4_hm: HashMap<u64, Vec<Arc<PacketFilter>>> = HashMap::new();
        for f in &all_filters {
            // include tcp, udp and icmp(icmpv6)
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

        let mut missed_count = 0;
        let mut matched_count = 0;
        let match_start_time = Instant::now();
        for r in &response {
            // If we perform l3 hashing here,
            // we will find that each subset becomes very large,
            // so we perform l4 hashing here
            // let l3_hash = l3_hash(r);
            let l4_tcp_udp_hash = l4_tcp_udp_hash(r, true);
            let l4_icmp_hash = l4_icmp_hash(r);
            let l4_icmpv6_hash = l4_icmpv6_hash(r);
            let l4_hashs = vec![l4_tcp_udp_hash, l4_icmp_hash, l4_icmpv6_hash];

            let mut hash_existed = false;
            for l4_hash in l4_hashs {
                match filter_l4_hm.get(&l4_hash) {
                    Some(fs) => {
                        hash_existed = true;
                        for f in fs {
                            if f.check_fast(r) {
                                let (only_ip, addr_and_port) = match &(**f) {
                                    PacketFilter::Layer4FilterTcpUdp(ft) => {
                                        let ret = match ft.get_ip_and_port() {
                                            Some(x) => Some(x),
                                            None => None,
                                        };
                                        (false, ret)
                                    }
                                    PacketFilter::Layer4FilterIcmp(fi) => {
                                        let ret = match fi.get_ip() {
                                            Some(addr) => Some((addr, 0)),
                                            None => None,
                                        };
                                        (true, ret)
                                    }
                                    PacketFilter::Layer4FilterIcmpv6(fi6) => {
                                        let ret = match fi6.get_ip() {
                                            Some(addr) => Some((addr, 0)),
                                            None => None,
                                        };
                                        (true, ret)
                                    }
                                    _ => (true, None),
                                };

                                if let Some((addr, port)) = addr_and_port {
                                    let state = if only_ip {
                                        loop_states.get_ip_mut(addr)
                                    } else {
                                        loop_states.get_ip_port_mut(addr, port)
                                    };

                                    if let Some(state) = state {
                                        matched_count += 1;
                                        state.data_recved = true;

                                        let net_info = &state.net_info;
                                        let addr = net_info.inferred_dst_addr;
                                        let original_addr = net_info.original_dst_addr;

                                        let cached = state.net_info.is_cached;
                                        let retries = state.retries;
                                        let dst_port = state.dst_port;

                                        let ping_status = parse_response(r, method)?;

                                        let ping_report = PingReport {
                                            addr,
                                            original_addr,
                                            port: dst_port,
                                            status: ping_status,
                                            retries,
                                            cached,
                                        };
                                        reports.push(ping_report);
                                    }
                                }
                                break;
                            }
                        }
                        break;
                    }
                    None => (),
                }
            }

            if !hash_existed {
                missed_count += 1;
            }
        }

        debug!(
            "send {}, recved {}, matched {}, missed: {}, cost: {:.3}s",
            send_count,
            response_len,
            matched_count,
            missed_count,
            match_start_time.elapsed().as_secs_f32()
        );
    }

    pistol_pings.finish(reports);
    Ok(pistol_pings)
}

pub(crate) fn tcp_syn_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::Syn,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}

pub(crate) fn tcp_ack_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::Ack,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}

pub(crate) fn udp_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::Udp,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}

pub(crate) fn icmp_echo_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::IcmpEcho,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}

pub(crate) fn icmp_timestamp_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::IcmpTimeStamp,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}

pub(crate) fn icmp_address_mask_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::IcmpAddressMask,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}

pub(crate) fn icmpv6_ping(
    ping_targets: Vec<PingTargetWithNetInfo>,
    if_name: &str,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HostPings, PistolError> {
    ping(
        ping_targets,
        PingMethod::Icmpv6Echo,
        if_name,
        timeout,
        max_retries,
        send_rate,
    )
}
