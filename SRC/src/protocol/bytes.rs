// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Big-endian readers and writers for the Dante wire — the ONLY place in the
//! codec that indexes a byte slice.
//!
//! WHY EVERY READER RETURNS `Option`. Every Dante reply is full of 16-bit
//! pointers ("the name of channel 3 starts at byte 0x011C"), and a pointer is
//! just a number the device (or an attacker, or a truncated datagram) chose.
//! If a read can fail it must say so rather than panic, so the parsers above
//! can turn a missing byte into a `ProtocolError` with `?`. There is no
//! `u16_at`-style panicking reader here on purpose.
//!
//! WHY STRINGS ARE BOUNDED AND LOSSY. Names on the wire are NUL-terminated C
//! strings reached through a pointer. `read_cstr` stops at the NUL, at the end
//! of the datagram, or at [`MAX_CSTR`] bytes — whichever comes first — and
//! never fails on bad UTF-8 (a device in a foreign locale must still show up,
//! with a replacement character, rather than vanish). Parsers that must be
//! strict about termination use [`read_cstr_strict`].
//!
//! Reference (public domain): chris-ritsen/network-audio-controller,
//! `packages/netaudio-core/src/bytes.rs`.

/// Longest string `read_cstr` will return. Dante names are ≤ 31 bytes; model
/// and manufacturer strings run longer; nothing legitimate approaches this.
pub const MAX_CSTR: usize = 256;

pub fn read_u8(data: &[u8], off: usize) -> Option<u8> {
    data.get(off).copied()
}

pub fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

pub fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = data.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// A NUL-terminated string at `off`, bounded by the datagram and [`MAX_CSTR`],
/// decoded lossily. `None` only when `off` is outside the datagram. An
/// unterminated tail is returned as far as it goes.
pub fn read_cstr(data: &[u8], off: usize) -> Option<String> {
    let tail = data.get(off..)?;
    if off >= data.len() {
        return None;
    }
    let limit = tail.len().min(MAX_CSTR);
    let end = tail[..limit].iter().position(|&b| b == 0).unwrap_or(limit);
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

/// Strict variant: the string MUST be NUL-terminated inside the datagram and
/// valid UTF-8. The pointer-table parsers use this, matching the reference,
/// so a reply whose name runs off the end is rejected, not half-read.
pub fn read_cstr_strict(data: &[u8], off: usize) -> Option<String> {
    let tail = data.get(off..)?;
    if off >= data.len() {
        return None;
    }
    let end = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..end]).ok().map(str::to_owned)
}

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Overwrite a big-endian u16 at `off` in an already-sized buffer. Used by the
/// encoders to back-patch pointers; returns false (and writes nothing) when
/// `off` is out of range, so an encoder bug cannot panic the simulator.
pub fn patch_u16(out: &mut [u8], off: usize, v: u16) -> bool {
    match off.checked_add(2).and_then(|end| out.get_mut(off..end)) {
        Some(slot) => {
            slot.copy_from_slice(&v.to_be_bytes());
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_big_endian_and_bounded() {
        let d = [0x12, 0x34, 0x56, 0x78, 0x9A];
        assert_eq!(read_u8(&d, 4), Some(0x9A));
        assert_eq!(read_u8(&d, 5), None);
        assert_eq!(read_u16(&d, 0), Some(0x1234));
        assert_eq!(read_u16(&d, 3), Some(0x789A));
        assert_eq!(read_u16(&d, 4), None);
        assert_eq!(read_u32(&d, 1), Some(0x3456_789A));
        assert_eq!(read_u32(&d, 2), None);
        assert_eq!(read_u16(&d, usize::MAX), None);
        assert_eq!(read_u32(&d, usize::MAX - 1), None);
    }

    #[test]
    fn cstr_stops_at_nul_end_or_cap() {
        let d = b"ab\0cd";
        assert_eq!(read_cstr(d, 0).as_deref(), Some("ab"));
        assert_eq!(read_cstr(d, 3).as_deref(), Some("cd"));
        assert_eq!(read_cstr(d, 5), None);
        assert_eq!(read_cstr(d, usize::MAX), None);
        let long = vec![b'x'; 1000];
        assert_eq!(read_cstr(&long, 0).map(|s| s.len()), Some(MAX_CSTR));
        assert_eq!(read_cstr(&[0xFF, 0xFE, 0], 0).as_deref(), Some("\u{FFFD}\u{FFFD}"));
    }

    #[test]
    fn strict_cstr_needs_a_terminator_and_utf8() {
        assert_eq!(read_cstr_strict(b"ab\0", 0).as_deref(), Some("ab"));
        assert_eq!(read_cstr_strict(b"ab", 0), None);
        assert_eq!(read_cstr_strict(&[0xFF, 0], 0), None);
    }

    #[test]
    fn writers_and_patch() {
        let mut v = Vec::new();
        put_u16(&mut v, 0xBEEF);
        put_u32(&mut v, 0x0102_0304);
        assert_eq!(v, [0xBE, 0xEF, 1, 2, 3, 4]);
        assert!(patch_u16(&mut v, 4, 0xAAAA));
        assert_eq!(&v[4..], &[0xAA, 0xAA]);
        assert!(!patch_u16(&mut v, 5, 1));
        assert!(!patch_u16(&mut v, usize::MAX, 1));
    }
}
