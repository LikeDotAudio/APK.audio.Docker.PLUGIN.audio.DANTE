// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The flow endpoint descriptor — `08 02 port ipv4` or `04 02 port` — read
//! and write.

use std::net::{IpAddr, Ipv4Addr};

use super::super::bytes::read_u16;

/// `08 02 port ipv4` (8 bytes) or `04 02 port` (4 bytes) at `at`.
pub(super) fn endpoint(b: &[u8], at: usize) -> Option<(Option<IpAddr>, u16)> {
    let len = *b.get(at)?;
    if b.get(at + 1) != Some(&2) {
        return None;
    }
    let port = read_u16(b, at + 2)?;
    match len {
        8 => {
            let ip = b.get(at + 4..at + 8)?;
            Some((Some(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]))), port))
        }
        4 => Some((None, port)),
        _ => None,
    }
}

/// Write the descriptor [`endpoint`] reads: `08 02 port ipv4` with an
/// address, `04 02 port` without.
pub(super) fn put_endpoint(out: &mut Vec<u8>, v4: Option<Ipv4Addr>, port: u16) {
    match v4 {
        Some(a) => {
            out.extend_from_slice(&[8, 2]);
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(&a.octets());
        }
        None => {
            out.extend_from_slice(&[4, 2]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
}
