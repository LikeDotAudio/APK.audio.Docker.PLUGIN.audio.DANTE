// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Pointer-to-C-string reads and the string-heap writer.
//!
//! Two readers on purpose: [`cstr_after_strict`] (the arc codec) refuses a
//! name that is not UTF-8; [`cstr_at`] (the subscription and flows codecs)
//! reads it lossily. Merging them would change what a foreign-locale or
//! hostile name parses to.

use super::super::ProtocolError;
use super::super::bytes::read_cstr_strict;
use super::errors::malformed;

/// A NUL-terminated UTF-8 string at absolute pointer `ptr`, which must lie at
/// or beyond `min` (past the record table).
pub(crate) fn cstr_after_strict(data: &[u8], ptr: usize, min: usize) -> Result<String, ProtocolError> {
    if ptr < min {
        return Err(malformed(format!("string pointer 0x{ptr:04X} points into the record table")));
    }
    read_cstr_strict(data, ptr).ok_or_else(|| malformed(format!("string at 0x{ptr:04X} is unterminated or not UTF-8")))
}

/// A NUL-terminated string at absolute pointer `ptr`, which must lie at
/// or beyond `min` (past the fixed records) — bounded, lossy UTF-8.
pub(crate) fn cstr_at(b: &[u8], ptr: u16, min: usize) -> Result<String, ProtocolError> {
    let at = usize::from(ptr);
    if ptr == 0 || at < min || at >= b.len() {
        return Err(malformed("string pointer out of range"));
    }
    let len = b[at..].iter().position(|c| *c == 0).ok_or_else(|| malformed("unterminated string"))?;
    Ok(String::from_utf8_lossy(&b[at..at + len]).into_owned())
}

/// `cstr_at`, except a zero pointer means "absent".
pub(crate) fn optional_cstr_at(b: &[u8], ptr: u16, min: usize) -> Result<Option<String>, ProtocolError> {
    if ptr == 0 { Ok(None) } else { cstr_at(b, ptr, min).map(Some) }
}

/// Append `s` and its terminating NUL to a string heap.
pub(crate) fn push_cstr(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}
