// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The sim's OWN byte codec — local on purpose (see "WHY ITS OWN ENCODERS" in
//! `sim`): an independent witness must not share the protocol modules' primitives.

use std::net::Ipv4Addr;

pub(super) const HEADER: usize = 10;
pub(super) const CONMON_HEADER: usize = 32;

/// An ARC reply: protocol, length, transaction, opcode, result, body.
pub fn arc_reply(protocol_id: u16, txn: u16, opcode: u16, result: u16, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(HEADER + body.len());
    put16(&mut p, protocol_id);
    put16(&mut p, (HEADER + body.len()) as u16);
    put16(&mut p, txn);
    put16(&mut p, opcode);
    put16(&mut p, result);
    p.extend_from_slice(body);
    p
}

/// Page window: channels `from..to` (0-based) starting at 1-based `start`,
/// at most `per_page`, and whether more follow.
pub(super) fn window(start: u16, total: usize, per_page: usize) -> (usize, usize, bool) {
    let from = usize::from(start.max(1)) - 1;
    if from >= total {
        return (0, 0, false);
    }
    let to = (from + per_page).min(total);
    (from, to, to < total)
}

/// Starting and ending channel from a channel query: [0,0,0,1,start,end] at 8.
pub(super) fn page_query(data: &[u8]) -> (u16, u16) {
    (rd16(data, 12).unwrap_or(1).max(1), rd16(data, 14).unwrap_or(0))
}

/// `08 02 port ipv4` — the endpoint descriptor every flow capture carries
/// (0.0.0.0 when the sim has no address yet).
pub(super) fn endpoint8(address: Option<Ipv4Addr>, port: u16) -> [u8; 8] {
    let ip = address.unwrap_or(Ipv4Addr::UNSPECIFIED).octets();
    let p = port.to_be_bytes();
    [8, 2, p[0], p[1], ip[0], ip[1], ip[2], ip[3]]
}

pub(super) fn z(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}
pub(super) fn rd16(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}
pub(super) fn rd32(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
pub(super) fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
pub(super) fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}
pub(super) fn set16(v: &mut [u8], at: usize, x: u16) {
    v[at..at + 2].copy_from_slice(&x.to_be_bytes());
}
/// NUL-terminated string at `at`; `None` if `at` is 0 or out of range.
pub(super) fn cstr(d: &[u8], at: usize) -> Option<String> {
    if at == 0 || at >= d.len() {
        return None;
    }
    let end = d[at..].iter().position(|b| *b == 0).map(|p| at + p).unwrap_or(d.len());
    Some(String::from_utf8_lossy(&d[at..end]).into_owned())
}
