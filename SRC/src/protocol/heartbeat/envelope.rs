// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The outer envelope and the record chain. The only place a heartbeat can
//! fail as a whole: a wrong protocol id, a length field that disagrees with
//! the datagram, or a record length that breaks the chain.

use super::consts::{HEARTBEAT_HEADER_SIZE, HEARTBEAT_PROTOCOL};
use crate::protocol::ProtocolError;
use crate::protocol::bytes::read_u16;

/// One raw record: its type and all its bytes (header included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub record_type: u16,
    pub bytes: &'a [u8],
}

/// Validate the envelope and split the record chain.
pub fn records(data: &[u8]) -> Result<Vec<Record<'_>>, ProtocolError> {
    if data.len() < HEARTBEAT_HEADER_SIZE {
        return Err(ProtocolError::Truncated { needed: HEARTBEAT_HEADER_SIZE, got: data.len() });
    }
    let protocol = read_u16(data, 0).unwrap_or(0);
    if protocol != HEARTBEAT_PROTOCOL {
        return Err(ProtocolError::Unexpected { protocol_id: protocol, opcode: 0 });
    }
    if read_u16(data, 2).map(usize::from) != Some(data.len()) {
        return Err(ProtocolError::BadLength);
    }
    let mut out = Vec::new();
    let mut off = HEARTBEAT_HEADER_SIZE;
    while off < data.len() {
        let len = usize::from(read_u16(data, off).ok_or(ProtocolError::Truncated { needed: off + 2, got: data.len() })?);
        if len < 4 || len % 4 != 0 {
            return Err(ProtocolError::Malformed(format!("heartbeat record length {len} at {off}")));
        }
        let bytes = data
            .get(off..off + len)
            .ok_or(ProtocolError::Truncated { needed: off + len, got: data.len() })?;
        out.push(Record { record_type: read_u16(bytes, 2).unwrap_or(0), bytes });
        off += len;
    }
    Ok(out)
}
