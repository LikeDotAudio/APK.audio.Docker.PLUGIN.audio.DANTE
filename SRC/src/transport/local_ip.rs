// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Which local IPv4 reaches a host, and every local IPv4
//! (`/proc/net/fib_trie`).

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

/// The local IPv4 the kernel would use to reach `dest` — found by
/// `connect()`ing a UDP socket (no packet is sent) and reading its local
/// address. For an IPv6 `dest` the answer is `None`; for an IPv4-mapped v6
/// address the embedded v4 is used.
pub fn local_ipv4_for(dest: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V4(v4) = dest.to_canonical() else {
        return None;
    };
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // Port 9 (discard) — connect() on UDP only consults the routing table.
    socket.connect((v4, 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(a) if !a.is_unspecified() => Some(a),
        _ => None,
    }
}

/// Every local, non-loopback IPv4 address, from `/proc/net/fib_trie` (the
/// `/32 host LOCAL` leaves). Used to join a multicast group on every
/// interface. Empty off Linux or when /proc is not mounted.
pub fn local_ipv4_addrs() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/proc/net/fib_trie")
        .map(|t| parse_fib_trie_locals(&t))
        .unwrap_or_default()
}

fn parse_fib_trie_locals(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut last: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|--") {
            last = rest.trim().parse().ok();
        } else if t.starts_with("/32")
            && t.contains("host LOCAL")
            && let Some(ip) = last.take()
            && !ip.is_loopback()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::test_support::LO;
    use std::net::Ipv6Addr;

    #[test]
    fn local_ipv4_for_loopback_is_loopback() {
        assert_eq!(local_ipv4_for(LO), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(local_ipv4_for(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
    }

    #[test]
    fn fib_trie_lists_local_addresses_once() {
        let t = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 44.44.0.0/16 2 0 2
        |-- 44.44.44.166
           /32 host LOCAL
        |-- 44.44.255.255
           /32 link BROADCAST
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
Local:
        |-- 44.44.44.166
           /32 host LOCAL
";
        assert_eq!(parse_fib_trie_locals(t), vec![Ipv4Addr::new(44, 44, 44, 166)]);
    }
}
