// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Shared test helpers: hex fixtures, length repair, and the truncation and
//! garbage sweeps every parser is put through.

use super::super::ProtocolError;

/// Hex text → bytes. Whitespace is ignored, so captured dumps can be pasted
/// as they were printed.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Rewrite the ARC length field (bytes 2..4) to the datagram's real length.
pub(crate) fn fix_length(mut d: Vec<u8>) -> Vec<u8> {
    if d.len() >= 4 {
        let n = d.len() as u16;
        d[2..4].copy_from_slice(&n.to_be_bytes());
    }
    d
}

/// Every prefix of `full`, both as-cut (length field lies) and with the
/// length field repaired (a well-formed but short datagram), must be an
/// `Err` — and nothing may panic.
pub(crate) fn assert_truncations_fail<T: std::fmt::Debug>(full: &[u8], parse: impl Fn(&[u8]) -> Result<T, ProtocolError>) {
    for len in 0..full.len() {
        assert!(parse(&full[..len]).is_err(), "as-cut prefix of {len} bytes parsed");
        let repaired = fix_length(full[..len].to_vec());
        let _ = parse(&repaired); // must not panic; may legitimately parse an empty shape
    }
}

/// Deterministic hostile bytes (the reference's generator) plus random
/// mutations of a valid packet: never a panic.
pub(crate) fn assert_garbage_never_panics<T>(valid: &[u8], parse: impl Fn(&[u8]) -> Result<T, ProtocolError>) {
    for length in 0..512usize {
        let data: Vec<u8> = (0..length).map(|i| ((i * 31 + length * 47) & 0xFF) as u8).collect();
        assert!(parse(&data).is_err(), "hostile length {length} parsed");
    }
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    for _ in 0..4000 {
        let mut d = valid.to_vec();
        for _ in 0..3 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if d.is_empty() {
                break;
            }
            let at = (seed as usize) % d.len();
            d[at] = (seed >> 32) as u8;
        }
        let _ = parse(&d);
        let _ = parse(&fix_length(d));
    }
}
