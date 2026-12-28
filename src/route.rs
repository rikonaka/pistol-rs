use crossnet::iface::MacAddr as CrossNetMacAddr;
use crossnet::neigh::NeighborCache;
use crossnet::neigh::get_neighbor_cache;
use crossnet::route::NetRouteAddr;
use crossnet::route::RouteCache;
use crossnet::route::get_route_cache;
use pnet::datalink;
use pnet::datalink::MacAddr;
use pnet::datalink::NetworkInterface;
use pnet::datalink::interfaces;
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::time::Duration;
use std::time::Instant;
use tracing::debug;
use tracing::warn;

use crate::MacScanTarget;
use crate::SendRate;
use crate::error::PistolError;
use crate::scan::arp_scan_raw;
use crate::scan::mac_scan;
use crate::scan::ndp_ra_scan_raw;

pub(crate) fn fake_interface() -> NetworkInterface {
    NetworkInterface {
        name: String::from("fake"),
        index: 0,
        mac: Some(MacAddr::zero()),
        ips: Vec::new(),
        flags: 0,
        description: String::new(),
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub(crate) struct NetInfo {
    pub inferred_dst_mac: MacAddr,
    pub inferred_src_mac: MacAddr,
    /// Inferred destination IP address.
    pub inferred_dst_addr: IpAddr,
    /// If user did not specify source IP address, we will use the IP address of the selected interface.
    pub inferred_src_addr: IpAddr,
    pub inferred_interface: NetworkInterface,
    /// Whether the network information is cached or inferred.
    pub cost: Duration,
    pub is_cached: bool,
    pub is_valid: bool,
    pub is_loopback: bool,
    /// Original user input destination IP address,
    /// which may be the same as infer_dst_addr if user input a valid IP address,
    /// or may be different if user input a hostname or an invalid IP address.
    pub original_dst_addr: IpAddr,
    pub original_src_addr: Option<IpAddr>,
}

impl NetInfo {
    pub(crate) fn fake() -> Self {
        NetInfo {
            inferred_dst_mac: MacAddr::zero(),
            inferred_src_mac: MacAddr::zero(),
            inferred_dst_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            inferred_src_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            inferred_interface: fake_interface(),
            cost: Duration::ZERO,
            is_cached: true,
            is_valid: false,
            is_loopback: false,
            original_dst_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            original_src_addr: None,
        }
    }
}

impl fmt::Display for NetInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.is_valid {
            let output = format!(
                "dst_mac: {}, src_mac: {}, dst_addr: {}, src_addr: {}, interface: {}",
                self.inferred_dst_mac,
                self.inferred_src_mac,
                self.inferred_dst_addr,
                self.inferred_src_addr,
                self.inferred_interface
            );
            write!(f, "{}", output)
        } else {
            let output = format!(
                "dst_addr: {} is down or unreachable",
                self.inferred_dst_addr
            );
            write!(f, "{}", output)
        }
    }
}

fn crossnet_mac_convert(mac: &CrossNetMacAddr) -> Result<MacAddr, PistolError> {
    let mac_octects = mac.octets();
    if mac_octects.len() < 6 {
        Err(PistolError::ParseMacAddrErr {
            mac: mac.to_string(),
        })
    } else {
        Ok(MacAddr::new(
            mac_octects[0],
            mac_octects[1],
            mac_octects[2],
            mac_octects[3],
            mac_octects[4],
            mac_octects[5],
        ))
    }
}

/// Return the sending interface and source address.
pub(crate) fn infer_interface(
    dst: IpAddr,
    src: Option<IpAddr>,
    neigh_cache: &NeighborCache,
    route_cache: &RouteCache,
) -> Result<(Option<NetworkInterface>, IpAddr), PistolError> {
    let ifs = datalink::interfaces();
    match src {
        Some(s) => {
            // Determine the interface name based on the source address.
            for i in &ifs {
                for ip in &i.ips {
                    if ip.ip() == s {
                        return Ok((Some(i.clone()), s));
                    }
                }
            }
        }
        None => {
            // First, check the routing table.
            // If there is a route to the destination address, use this route.
            // If not, use the default route.
            let route = match route_cache.search_route(&dst) {
                Some(nr) => nr,
                None => {
                    // Return default route if no route found,
                    // but we need to check if the default route is valid.
                    match route_cache.get_default_route() {
                        Some(dr) => dr,
                        None => return Err(PistolError::CanNotFoundRoute { dst }),
                    }
                }
            };

            // Obtain the address of the router.
            let dst2 = match route.gateway {
                Some(gateway) => match gateway {
                    NetRouteAddr::IpAddr(gateway_addr) => gateway_addr,
                    _ => dst,
                },
                None => dst,
            };

            // Query the neighbor table to obtain the interface name.
            match neigh_cache.search_ifname(&dst2)? {
                Some(n) => {
                    for i in &ifs {
                        if i.name == n {
                            for ip in &i.ips {
                                if ip.contains(dst2) {
                                    let x = ip.ip();
                                    return Ok((Some(i.clone()), x));
                                }
                            }
                        }
                    }
                }
                None => {
                    // Very rare case, if the neighbor cache does not
                    // have the interface name for the destination address,
                    // obtain the address manually.
                    for i in &ifs {
                        for ip in &i.ips {
                            if ip.contains(dst) {
                                let x = ip.ip();
                                return Ok((Some(i.clone()), x));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok((None, IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
}

fn detect_mac(
    dst_addr: IpAddr,
    if_name: &str,
    timeout: Duration,
) -> Result<Option<MacAddr>, PistolError> {
    match dst_addr {
        IpAddr::V4(d4) => {
            let (macs, _dur) = arp_scan_raw(d4, if_name, timeout, 2)?;
            if macs.len() > 0 {
                Ok(Some(macs[0]))
            } else {
                warn!("can not detect mac address for the destination address {dst_addr}");
                Ok(None)
            }
        }
        IpAddr::V6(d6) => {
            let (macs, _dur) = ndp_ra_scan_raw(d6, if_name, timeout, 2)?;
            if macs.len() > 0 {
                Ok(Some(macs[0]))
            } else {
                warn!("can not detect mac address for the destination address {dst_addr}");
                Ok(None)
            }
        }
    }
}

/// If it is the IP address of the local machine, return the localhost interface.
fn is_local_address(addr: IpAddr) -> Option<NetworkInterface> {
    let mut is_local = false;
    let interfaces = interfaces();
    for it in &interfaces {
        for ipn in &it.ips {
            if ipn.ip() == addr {
                is_local = true;
            }
        }
    }
    if is_local {
        for it in &interfaces {
            if it.is_loopback() {
                return Some(it.clone());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct InferIntermediate {
    original_dst_addr: IpAddr,
    original_src_addr: Option<IpAddr>,
    inferred_dst_addr: IpAddr,
    inferred_src_addr: IpAddr,
    inferred_dst_mac: Option<MacAddr>,
    inferred_src_mac: MacAddr,
    inferred_interface: NetworkInterface,
    inferred_interface_name: String,
}

pub(crate) fn infer_net_info_multi(
    infer_targets: &[(IpAddr, Option<IpAddr>)],
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
) -> Result<HashMap<IpAddr, NetInfo>, PistolError> {
    let start = Instant::now();
    let mut primary_vec = Vec::new();

    let neigh_cache = get_neighbor_cache()?;
    let route_cache = get_route_cache()?;

    for (dst, src) in infer_targets {
        let ii = match is_local_address(*dst) {
            Some(inferred_interface) => {
                // The target IP is the local IP address,
                // which is converted to 127.0.0.1, and the same MAC address will used.
                let inferred_dst_addr = if dst.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                } else {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                };
                let inferred_src_addr = inferred_dst_addr;

                // only obtain the name from the returned interface
                let inferred_src_mac = MacAddr::zero();
                let inferred_dst_mac = Some(inferred_src_mac);
                let inferred_interface_name = inferred_interface.name.clone();
                let inferred_interface = inferred_interface;
                InferIntermediate {
                    original_dst_addr: *dst,
                    original_src_addr: *src,
                    inferred_dst_addr,
                    inferred_src_addr,
                    inferred_dst_mac,
                    inferred_src_mac,
                    inferred_interface,
                    inferred_interface_name,
                }
            }
            None => {
                let route = match route_cache.search_route(dst) {
                    Some(nr) => nr,
                    None => {
                        // Return default route if no route found,
                        // but we need to check if the default route is valid.
                        match route_cache.get_default_route() {
                            Some(dr) => dr,
                            None => return Err(PistolError::CanNotFoundRoute { dst: *dst }),
                        }
                    }
                };

                let inferred_dst_mac = match &route.gateway {
                    Some(nra) => {
                        // If the route has a gateway,
                        // means the destination is not in the same subnet,
                        // we need to use the gateway's mac address as the destination mac address.
                        match nra {
                            NetRouteAddr::IpPool(_p) => {
                                // The route addr can not be IpPool.
                                return Err(PistolError::RouteAddrTypeError);
                            }
                            NetRouteAddr::IpAddr(route_addr) => {
                                match neigh_cache.search_mac(route_addr) {
                                    Some(route_mac) => {
                                        let mac = crossnet_mac_convert(&route_mac)?;
                                        Some(mac)
                                    }
                                    None => {
                                        // send arp(ipv4) or ndp(ipv6) to get the mac address of the gateway
                                        None
                                    }
                                }
                            }
                            NetRouteAddr::MacAddr(route_mac) => {
                                // The route addr is a mac address, we can use it directly.
                                let mac = crossnet_mac_convert(route_mac)?;
                                Some(mac)
                            }
                        }
                    }
                    None => {
                        match neigh_cache.search_mac(&dst) {
                            Some(mac) => {
                                let mac = crossnet_mac_convert(&mac)?;
                                Some(mac)
                            }
                            None => {
                                // send arp(ipv4) or ndp(ipv6) to get the mac address of the destination
                                None
                            }
                        }
                    }
                };

                let (ii, si) = infer_interface(*dst, *src, &neigh_cache, &route_cache)?;
                let inferred_interface = match ii {
                    Some(i) => i,
                    None => return Err(PistolError::CanNotFoundInterface { addr: *dst }),
                };

                let if_name = inferred_interface.name.clone();

                let inferred_src_mac = match inferred_interface.mac {
                    Some(mac) => mac,
                    None => return Err(PistolError::CanNotFoundSrcMacAddress),
                };

                // If the route has a gateway,
                // we need to use the gateway's IP address as the destination IP address.
                let inferred_dst_addr = match &route.gateway {
                    Some(nra) => match nra {
                        NetRouteAddr::IpAddr(route_addr) => route_addr.clone(),
                        _ => *dst,
                    },
                    None => *dst,
                };

                let inferred_src_addr = match src {
                    Some(s) => *s,
                    None => {
                        // If user did not specify source IP address,
                        // we will use the IP address of the selected interface.
                        si
                    }
                };

                InferIntermediate {
                    original_dst_addr: *dst,
                    original_src_addr: *src,
                    inferred_dst_addr,
                    inferred_src_addr,
                    inferred_dst_mac,
                    inferred_src_mac,
                    inferred_interface,
                    inferred_interface_name: if_name,
                }
            }
        };

        primary_vec.push(ii);
    }

    let mut pending_scan: HashMap<String, Vec<MacScanTarget>> = HashMap::new();
    for ii in &primary_vec {
        match ii.inferred_dst_mac {
            Some(_) => (),
            None => {
                let mt = MacScanTarget {
                    dst_addr: ii.original_dst_addr,
                    src_addr: ii.original_src_addr,
                    original: None,
                };

                match pending_scan.get_mut(&ii.inferred_interface_name) {
                    Some(v) => {
                        v.push(mt);
                    }
                    None => {
                        pending_scan.insert(ii.inferred_interface_name.clone(), vec![mt]);
                    }
                }
            }
        }
    }

    let mut ip_mac_hm = HashMap::new();
    // scan all host here instead of scan individul
    for (if_name, targets) in &pending_scan {
        let mac_scan_ret = mac_scan(targets, if_name, timeout, max_retries, send_rate)?;

        for r in mac_scan_ret.mac_reports {
            let dst = r.addr;
            let mac = r.mac;
            match mac {
                Some(m) => {
                    ip_mac_hm.insert(dst, m);
                }
                None => (), // ignore no mac result
            }
        }
    }

    let mut rets = HashMap::new();
    for ii in &primary_vec {
        let cost = start.elapsed();
        let is_valid = true;
        let is_loopback = ii.inferred_interface.is_loopback();
        let origin_dst_addr = ii.original_dst_addr;
        let origin_src_addr = ii.original_src_addr;
        let mut is_cached = true;
        // If the mac can be found in the cache,
        // the cached result will be used;
        // if not, the result from the mac scan will be used.
        let inferred_dst_mac = match ii.inferred_dst_mac {
            Some(m) => m,
            None => {
                is_cached = false;
                match ip_mac_hm.get(&origin_dst_addr) {
                    Some(m) => *m,
                    None => continue,
                }
            }
        };
        let inferred_src_mac = ii.inferred_src_mac;
        let inferred_dst_addr = ii.inferred_dst_addr;
        let inferred_src_addr = ii.inferred_src_addr;
        let inferred_interface = ii.inferred_interface.clone();

        let ni = NetInfo {
            inferred_dst_mac,
            inferred_src_mac,
            inferred_dst_addr,
            inferred_src_addr,
            inferred_interface,
            cost,
            is_cached,
            is_valid,
            is_loopback,
            original_dst_addr: origin_dst_addr,
            original_src_addr: origin_src_addr,
        };

        rets.insert(origin_dst_addr, ni);
    }

    Ok(rets)
}

pub(crate) fn infer_net_info(
    dst: IpAddr,
    src: Option<IpAddr>,
    timeout: Duration,
) -> Result<Option<NetInfo>, PistolError> {
    let start = Instant::now();
    let mut is_cached = true;

    match is_local_address(dst) {
        Some(inferred_interface) => {
            // The target IP is the local IP address,
            // which is converted to 127.0.0.1, and the same MAC address will used.
            let inferred_dst_addr = if dst.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            };
            let inferred_src_addr = inferred_dst_addr;

            // only obtain the name from the returned interface
            let inferred_src_mac = MacAddr::zero();
            let inferred_dst_mac = inferred_src_mac;

            let ni = NetInfo {
                inferred_dst_mac,
                inferred_src_mac,
                inferred_dst_addr,
                inferred_src_addr,
                inferred_interface,
                cost: start.elapsed(),
                is_cached,
                is_valid: true,
                is_loopback: true,
                original_dst_addr: dst,
                original_src_addr: src,
            };

            Ok(Some(ni))
        }
        None => {
            let neigh_cache = get_neighbor_cache()?;
            let route_cache = get_route_cache()?;

            debug!("infer_net_info: dst: {}, src: {:?}", dst, src);

            let route = match route_cache.search_route(&dst) {
                Some(nr) => nr,
                None => {
                    // Return default route if no route found,
                    // but we need to check if the default route is valid.
                    match route_cache.get_default_route() {
                        Some(dr) => dr,
                        None => return Err(PistolError::CanNotFoundRoute { dst }),
                    }
                }
            };
            // println!("{route}");

            let if_name = "all";

            let inferred_dst_mac = match &route.gateway {
                Some(nra) => {
                    // If the route has a gateway,
                    // means the destination is not in the same subnet,
                    // we need to use the gateway's mac address as the destination mac address.
                    match nra {
                        NetRouteAddr::IpPool(_p) => {
                            // The route addr can not be IpPool.
                            return Err(PistolError::RouteAddrTypeError);
                        }
                        NetRouteAddr::IpAddr(route_addr) => {
                            match neigh_cache.search_mac(route_addr) {
                                Some(route_mac) => crossnet_mac_convert(&route_mac)?,
                                None => {
                                    // send arp(ipv4) or ndp(ipv6) to get the mac address of the gateway
                                    is_cached = false;
                                    match detect_mac(*route_addr, if_name, timeout)? {
                                        Some(mac) => mac,
                                        None => return Ok(None),
                                    }
                                }
                            }
                        }
                        NetRouteAddr::MacAddr(route_mac) => {
                            // The route addr is a mac address, we can use it directly.
                            crossnet_mac_convert(route_mac)?
                        }
                    }
                }
                None => {
                    match neigh_cache.search_mac(&dst) {
                        Some(mac) => crossnet_mac_convert(&mac)?,
                        None => {
                            // send arp(ipv4) or ndp(ipv6) to get the mac address of the destination
                            is_cached = false;
                            match detect_mac(dst, if_name, timeout)? {
                                Some(mac) => mac,
                                None => return Ok(None),
                            }
                        }
                    }
                }
            };

            let (ii, si) = infer_interface(dst, src, &neigh_cache, &route_cache)?;
            let inferred_interface = match ii {
                Some(i) => i,
                None => return Err(PistolError::CanNotFoundInterface { addr: dst }),
            };

            let inferred_src_mac = match inferred_interface.mac {
                Some(mac) => mac,
                None => return Err(PistolError::CanNotFoundSrcMacAddress),
            };

            // If the route has a gateway,
            // we need to use the gateway's IP address as the destination IP address.
            let inferred_dst_addr = match &route.gateway {
                Some(nra) => match nra {
                    NetRouteAddr::IpAddr(route_addr) => route_addr.clone(),
                    _ => dst,
                },
                None => dst,
            };

            let inferred_src_addr = match src {
                Some(s) => s,
                None => {
                    // If user did not specify source IP address,
                    // we will use the IP address of the selected interface.
                    si
                }
            };
            let is_loopback = inferred_interface.is_loopback();

            let ni = NetInfo {
                inferred_dst_mac,
                inferred_src_mac,
                inferred_dst_addr,
                inferred_src_addr,
                inferred_interface,
                cost: start.elapsed(),
                is_cached,
                is_valid: true,
                is_loopback,
                original_dst_addr: dst,
                original_src_addr: src,
            };
            Ok(Some(ni))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    #[test]
    fn test_infer_net_info() {
        let start = Instant::now();
        // let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 5, 78));
        let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 5, 131));
        let src = None;
        let timeout = Duration::from_secs_f32(1.0);
        match infer_net_info(dst, src, timeout).unwrap() {
            Some(infer_result) => {
                println!(
                    "infer result: {}, elapsed: {:?}",
                    infer_result.inferred_dst_mac,
                    start.elapsed()
                );
            }
            None => {
                println!("infer result: None, elapsed: {:?}", start.elapsed());
            }
        }
    }
}
