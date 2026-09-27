// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 16-byte channel format block: sample rate u32 at 0, then the PCM
//! encoding words (current bit depth u16 at 6) and the encoding bitmap.
//!
//! Only the writer is shared. The readers stay with their codecs: arc keeps
//! only 16/24/32-bit encodings, subscription keeps any non-zero byte.

use super::super::bytes::{put_u16, put_u32};

pub(crate) const CHANNEL_FORMAT_SIZE: usize = 16;

/// The format block for `rate` Hz at `bits`-bit PCM (16 / 24 / 32; anything
/// else is written with the 24-bit bitmap).
pub(crate) fn encode_channel_format(rate: u32, bits: u16) -> [u8; CHANNEL_FORMAT_SIZE] {
    let bitmap = match bits {
        16 => 0x0002,
        32 => 0x0008,
        _ => 0x0004,
    };
    let mut out = Vec::with_capacity(CHANNEL_FORMAT_SIZE);
    put_u32(&mut out, rate);
    for w in [0x0101, bits, 0x0400, bits, bits, bitmap] {
        put_u16(&mut out, w);
    }
    let mut block = [0u8; CHANNEL_FORMAT_SIZE];
    block.copy_from_slice(&out);
    block
}
