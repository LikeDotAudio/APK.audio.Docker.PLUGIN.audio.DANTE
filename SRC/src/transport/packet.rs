// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Header peeks shared by the transports: the transaction id and opcode of an
//! ARC/CMC packet, buffer sizes, and the i/o error mapping.

use super::contract::TransportError;
use crate::protocol::bytes::read_u16;
use std::io;

/// The largest datagram UDP can carry. Dante replies are far smaller, but a
/// short buffer silently truncates, and a truncated page parses as garbage.
pub(super) const MAX_DATAGRAM: usize = 65_536;

/// A reply must at least reach the transaction id (bytes 4..6) to be matched.
pub(super) const MIN_MATCHABLE: usize = 6;

/// Pull the transaction id out of an ARC/CMC packet, if it is long enough.
pub(super) fn transaction_id_of(packet: &[u8]) -> Option<u16> {
    read_u16(packet, 4)
}

/// Pull the opcode out of an ARC/CMC packet (bytes 6..8), if present.
pub(super) fn opcode_of(packet: &[u8]) -> Option<u16> {
    read_u16(packet, 6)
}

pub(super) fn io_err(e: io::Error) -> TransportError {
    TransportError::Io(e.to_string())
}
