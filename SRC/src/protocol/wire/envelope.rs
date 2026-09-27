// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The ten-byte ARC header, in both directions: split, check, build, reply.
//!
//! ```text
//!  0      2        4          6        8              10
//! +------+--------+----------+--------+--------------+------------------
//! | prot | length | txn id   | opcode | result code  | body …
//! +------+--------+----------+--------+--------------+------------------
//! ```
//!
//! All big-endian. `length` is the WHOLE datagram, header included; a reply
//! whose length field disagrees with what arrived is rejected (a truncated
//! datagram and a spliced one both fail here, before any pointer is chased).
//! A request carries result code `0x0000`; a reply carries the device's
//! verdict — `0x0001` success, `0x8112` success-with-more-pages, anything else
//! a refusal. That symmetry is why [`build`] and [`encode_reply`] take the
//! same arguments and [`Envelope::body`] means the same thing for both.
//!
//! [`frame8`] and [`reply`] are the subscription/flows codec's older forms
//! (an 8-byte request header whose body carries the reserved word; a reply
//! that does not clip its body). They stay, byte-for-byte, until those
//! modules move to [`build`] / [`encode_reply`].

use super::super::bytes::{put_u16, read_u16};
use super::super::{
    DEVICE_ARC_PORT, PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F,
    ProtocolError, RESULT_MORE_PAGES, RESULT_REQUEST, RESULT_SUCCESS, Request,
};
use super::errors::truncated;

pub const HEADER_SIZE: usize = 10;

/// Any protocol id this crate treats as ARC.
pub fn is_arc_protocol(protocol_id: u16) -> bool {
    matches!(
        protocol_id,
        PROTOCOL_ARC | PROTOCOL_ARC_2729 | PROTOCOL_ARC_2801 | PROTOCOL_ARC_2809 | PROTOCOL_ARC_280F
    )
}

/// The modern families, `0x2809` / `0x280F`.
pub fn is_modern(protocol_id: u16) -> bool {
    protocol_id == PROTOCOL_ARC_2809 || protocol_id == PROTOCOL_ARC_280F
}

/// The ten-byte header of any ARC datagram, and what follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub protocol_id: u16,
    pub length: u16,
    pub transaction_id: u16,
    pub opcode: u16,
    /// `RESULT_REQUEST` (0) on a request; the device's verdict on a reply.
    pub result_code: u16,
    /// Everything after the header.
    pub body: &'a [u8],
}

/// Split a datagram into header + body. Checks size and the length field
/// only — no opinion yet on protocol, opcode or result.
pub fn envelope(data: &[u8]) -> Result<Envelope<'_>, ProtocolError> {
    if data.len() < HEADER_SIZE {
        return Err(truncated(HEADER_SIZE, data.len()));
    }
    let word = |off| read_u16(data, off).ok_or(truncated(HEADER_SIZE, data.len()));
    let length = word(2)?;
    if usize::from(length) != data.len() {
        return Err(ProtocolError::BadLength);
    }
    Ok(Envelope {
        protocol_id: word(0)?,
        length,
        transaction_id: word(4)?,
        opcode: word(6)?,
        result_code: word(8)?,
        body: &data[HEADER_SIZE..],
    })
}

/// A reply to `opcode`, and the device said yes. `RESULT_MORE_PAGES` is a yes.
/// Wrong family/opcode → `Unexpected`; any other result → `Rejected`.
pub fn check(data: &[u8], opcode: u16) -> Result<Envelope<'_>, ProtocolError> {
    let env = envelope(data)?;
    if !is_arc_protocol(env.protocol_id) || env.opcode != opcode {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    match env.result_code {
        RESULT_SUCCESS | RESULT_MORE_PAGES => Ok(env),
        code => Err(ProtocolError::Rejected { code }),
    }
}

/// [`check`], plus the reply must be in one of the families the reference has
/// seen carry this structure.
pub(crate) fn expect_family<'a>(data: &'a [u8], opcode: u16, families: &[u16]) -> Result<Envelope<'a>, ProtocolError> {
    let env = check(data, opcode)?;
    if !families.contains(&env.protocol_id) {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    Ok(env)
}

/// Envelope + (protocol, opcode) in `accepted` + a success/more result.
pub(crate) fn expect<'a>(b: &'a [u8], accepted: &[(u16, u16)]) -> Result<Envelope<'a>, ProtocolError> {
    let env = envelope(b)?;
    if !accepted.contains(&(env.protocol_id, env.opcode)) {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    match env.result_code {
        RESULT_SUCCESS | RESULT_MORE_PAGES => Ok(env),
        code => Err(ProtocolError::Rejected { code }),
    }
}

fn frame(protocol_id: u16, txn: u16, opcode: u16, result_code: u16, body: &[u8]) -> Vec<u8> {
    // The length field is 16 bits. Every body this module builds is a few
    // dozen bytes; a caller handing `build`/`encode_reply` more than 64 KiB
    // gets the body clipped so the datagram stays self-consistent rather
    // than a length field that lies.
    let body = &body[..body.len().min(usize::from(u16::MAX) - HEADER_SIZE)];
    let length = (HEADER_SIZE + body.len()) as u16;
    let mut out = Vec::with_capacity(usize::from(length));
    put_u16(&mut out, protocol_id);
    put_u16(&mut out, length);
    put_u16(&mut out, txn);
    put_u16(&mut out, opcode);
    put_u16(&mut out, result_code);
    out.extend_from_slice(body);
    out
}

/// A request datagram for the device's ARC port. `body` is what follows the
/// ten-byte header (the result word is written as `RESULT_REQUEST`).
pub fn build(protocol_id: u16, txn: u16, opcode: u16, body: &[u8]) -> Request {
    Request {
        port: DEVICE_ARC_PORT,
        protocol_id,
        opcode,
        transaction_id: txn,
        bytes: frame(protocol_id, txn, opcode, RESULT_REQUEST, body),
    }
}

/// A reply datagram — what a device (the simulator) sends back.
pub fn encode_reply(protocol_id: u16, txn: u16, opcode: u16, result_code: u16, body: &[u8]) -> Vec<u8> {
    frame(protocol_id, txn, opcode, result_code, body)
}

/// An ARC request: protocol, total length, transaction, opcode, body (the
/// body starts with the reserved result word).
pub(crate) fn frame8(protocol_id: u16, txn: u16, opcode: u16, body: &[u8]) -> Request {
    let mut bytes = Vec::with_capacity(8 + body.len());
    bytes.extend_from_slice(&protocol_id.to_be_bytes());
    bytes.extend_from_slice(&((8 + body.len()).min(usize::from(u16::MAX)) as u16).to_be_bytes());
    bytes.extend_from_slice(&txn.to_be_bytes());
    bytes.extend_from_slice(&opcode.to_be_bytes());
    bytes.extend_from_slice(body);
    Request { port: DEVICE_ARC_PORT, protocol_id, opcode, transaction_id: txn, bytes }
}

/// An ARC reply: request header + result code + body.
pub(crate) fn reply(protocol_id: u16, txn: u16, opcode: u16, result_code: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(10 + body.len());
    bytes.extend_from_slice(&protocol_id.to_be_bytes());
    bytes.extend_from_slice(&((10 + body.len()).min(usize::from(u16::MAX)) as u16).to_be_bytes());
    bytes.extend_from_slice(&txn.to_be_bytes());
    bytes.extend_from_slice(&opcode.to_be_bytes());
    bytes.extend_from_slice(&result_code.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

/// Validate an 8-byte request header (no result code) → (protocol, opcode).
pub(crate) fn request_ids(bytes: &[u8]) -> Result<(u16, u16), ProtocolError> {
    let (Some(protocol_id), Some(len), Some(opcode)) = (read_u16(bytes, 0), read_u16(bytes, 2), read_u16(bytes, 6)) else {
        return Err(ProtocolError::Truncated { needed: 8, got: bytes.len() });
    };
    if usize::from(len) != bytes.len() {
        return Err(ProtocolError::BadLength);
    }
    Ok((protocol_id, opcode))
}
