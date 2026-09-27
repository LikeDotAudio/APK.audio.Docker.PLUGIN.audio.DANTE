// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Which interface's MAC reaches a host — `/proc/net/route`,
//! `/proc/net/ipv6_route` and `/sys/class/net`, no sockets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The MAC of the interface that carries traffic to `dest` — what Dante
/// conmon/metering packets must carry as the controller's identity.
///
/// Linux only, and without `unsafe` or shelling out: the egress interface is
/// the longest-prefix, lowest-metric match in `/proc/net/route` (IPv4) or
/// `/proc/net/ipv6_route` (IPv6) — the same main-table lookup the kernel
/// makes, and the kernel picks its source address on that same interface, so
/// it is the interface owning [`local_ipv4_for`]'s answer. The MAC is then
/// `/sys/class/net/<if>/address`. Loopback (all-zero MAC) and policy-routed
/// setups outside the main table give `None`.
pub fn local_mac_for(dest: IpAddr) -> Option<[u8; 6]> {
    let iface = match dest.to_canonical() {
        IpAddr::V4(v4) => {
            let table = std::fs::read_to_string("/proc/net/route").ok()?;
            route_iface_v4(&table, v4)?
        }
        IpAddr::V6(v6) => {
            let table = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
            route_iface_v6(&table, v6)?
        }
    };
    mac_of_iface(&iface)
}

/// `/sys/class/net/<iface>/address` → bytes; `None` for all-zero (loopback,
/// tunnels) or anything unreadable. The name is refused if it could escape
/// the directory.
pub fn mac_of_iface(iface: &str) -> Option<[u8; 6]> {
    if iface.is_empty() || iface.contains('/') || iface.contains("..") {
        return None;
    }
    let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
    parse_mac(&text).filter(|m| m.iter().any(|b| *b != 0))
}

/// "aa:bb:cc:dd:ee:ff" → bytes.
fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for slot in &mut mac {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(mac)
}

/// Longest-prefix match over `/proc/net/route` text. Addresses and masks are
/// hex in host byte order (little-endian on every Linux target we build for),
/// so they are read as u32 and converted with `from_le` — i.e. the file's
/// bytes are the address in network order.
fn route_iface_v4(table: &str, dest: Ipv4Addr) -> Option<String> {
    const RTF_UP: u32 = 0x0001;
    let d = u32::from(dest);
    let mut best: Option<(u32, u32, String)> = None; // (prefix len, metric, iface)
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let (Ok(net), Ok(flags), Ok(metric), Ok(mask)) = (
            u32::from_str_radix(f[1], 16),
            u32::from_str_radix(f[3], 16),
            f[6].parse::<u32>(),
            u32::from_str_radix(f[7], 16),
        ) else {
            continue;
        };
        if flags & RTF_UP == 0 {
            continue;
        }
        let net = u32::from_be_bytes(net.to_le_bytes());
        let mask = u32::from_be_bytes(mask.to_le_bytes());
        if d & mask != net & mask {
            continue;
        }
        let len = mask.count_ones();
        let better = match &best {
            None => true,
            Some((bl, bm, _)) => len > *bl || (len == *bl && metric < *bm),
        };
        if better {
            best = Some((len, metric, f[0].to_string()));
        }
    }
    best.map(|(_, _, i)| i)
}

/// Longest-prefix match over `/proc/net/ipv6_route` text (32-hex address,
/// hex prefix length, …, metric at field 5, iface last). Loopback and
/// reject routes (iface `lo`) are left in — `mac_of_iface` refuses `lo`'s
/// all-zero MAC anyway.
fn route_iface_v6(table: &str, dest: Ipv6Addr) -> Option<String> {
    let d = u128::from(dest);
    let mut best: Option<(u32, u32, String)> = None;
    for line in table.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Ok(net), Ok(len), Ok(metric)) = (
            u128::from_str_radix(f[0], 16),
            u32::from_str_radix(f[1], 16),
            u32::from_str_radix(f[5], 16),
        ) else {
            continue;
        };
        if len > 128 {
            continue;
        }
        let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
        if d & mask != net & mask {
            continue;
        }
        let better = match &best {
            None => true,
            Some((bl, bm, _)) => len > *bl || (len == *bl && metric < *bm),
        };
        if better {
            best = Some((len, metric, f[9].to_string()));
        }
    }
    best.map(|(_, _, i)| i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_has_no_mac() {
        assert_eq!(mac_of_iface("lo"), None);
        assert_eq!(mac_of_iface("../etc"), None);
    }

    #[test]
    fn parse_mac_accepts_sysfs_text_only() {
        assert_eq!(parse_mac("00:1d:c1:0a:0b:ff\n"), Some([0x00, 0x1d, 0xc1, 0x0a, 0x0b, 0xff]));
        assert_eq!(parse_mac("00:1d:c1:0a:0b"), None);
        assert_eq!(parse_mac("00:1d:c1:0a:0b:ff:01"), None);
        assert_eq!(parse_mac("zz:1d:c1:0a:0b:ff"), None);
    }

    const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
enp12s0\t00000000\t012C2C2C\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlp13s0\t00000000\t012C2C2C\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp12s0\t00002C2C\t00000000\t0001\t0\t0\t100\t0000FFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
down0\t0000A8C0\t00000000\t0000\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

    #[test]
    fn route_lookup_picks_longest_prefix_then_lowest_metric() {
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(44, 44, 1, 2)).as_deref(), Some("enp12s0"));
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(172, 17, 0, 5)).as_deref(), Some("docker0"));
        // Default route: enp12s0 (metric 100) beats wlp13s0 (600).
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(8, 8, 8, 8)).as_deref(), Some("enp12s0"));
        // A route that is not UP is skipped.
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(192, 168, 0, 9)).as_deref(), Some("enp12s0"));
        assert_eq!(route_iface_v4("garbage\nnot a route\n", Ipv4Addr::new(1, 1, 1, 1)), None);
    }

    #[test]
    fn route_lookup_v6() {
        let t = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0
";
        let ll: Ipv6Addr = "fe80::1234".parse().expect("v6");
        assert_eq!(route_iface_v6(t, ll).as_deref(), Some("eth1"));
        let global: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        assert_eq!(route_iface_v6(t, global).as_deref(), Some("eth0"));
    }
}
