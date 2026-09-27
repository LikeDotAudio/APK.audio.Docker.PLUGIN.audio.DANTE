// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Channel count (0x1000): the request, the reply parser, and the
//! simulator's reply body.

use super::super::bytes::{put_u16, read_u16};
use super::super::wire::envelope::{HEADER_SIZE, build, expect_family as expect};
use super::super::wire::errors::truncated;
use super::super::{PROTOCOL_ARC, ProtocolError, Request};
use super::consts::{COMMON_ARC_PROTOCOL_IDS, OPCODE_CHANNEL_COUNT, legacy_or_2809};

pub fn request_channel_count(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_CHANNEL_COUNT, &[])
}

/// Channel count on a chosen family (`0x27FF` or `0x2809` only).
pub fn request_channel_count_for(protocol_id: u16, txn: u16) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    Ok(build(protocol_id, txn, OPCODE_CHANNEL_COUNT, &[]))
}

/// The channel-count reply in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelCount {
    pub tx: u16,
    pub rx: u16,
    /// First body word. Bit 0x1000 means the device authors TX flows with
    /// the modern (0x2809) commands — the flows module wants to know.
    pub capability_word: u16,
    pub modern_flow_authoring: bool,
}

pub fn parse_channel_count_detail(data: &[u8]) -> Result<ChannelCount, ProtocolError> {
    let env = expect(data, OPCODE_CHANNEL_COUNT, &COMMON_ARC_PROTOCOL_IDS)?;
    if env.body.len() < 6 {
        return Err(truncated(HEADER_SIZE + 6, data.len()));
    }
    let word = |off| read_u16(env.body, off).ok_or(truncated(HEADER_SIZE + 6, data.len()));
    let capability_word = word(0)?;
    Ok(ChannelCount {
        tx: word(2)?,
        rx: word(4)?,
        capability_word,
        modern_flow_authoring: capability_word & 0x1000 != 0,
    })
}

/// `(tx, rx)` channel counts.
pub fn parse_channel_count(data: &[u8]) -> Result<(u16, u16), ProtocolError> {
    parse_channel_count_detail(data).map(|c| (c.tx, c.rx))
}

/// Simulator: a channel-count reply body shaped like the captured AVIO ones
/// (38 bytes: capability word, tx, rx, then reserved words).
pub fn encode_channel_count_body(tx: u16, rx: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(38);
    put_u16(&mut body, 0);
    put_u16(&mut body, tx);
    put_u16(&mut body, rx);
    body.resize(38, 0);
    body
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::*;
    use crate::protocol::*;

    #[test]
    fn channel_count_captured() {
        let d = hex(CHANNEL_COUNT_AVIO_AES3);
        assert_eq!(parse_channel_count(&d), Ok((2, 2)));
        let detail = parse_channel_count_detail(&d).unwrap();
        assert_eq!(detail.capability_word, 0x0df9);
        assert!(!detail.modern_flow_authoring);
        // Reference synthetic: capability 0x1030 → modern flow authoring.
        let mut body = encode_channel_count_body(260, 520);
        body[0..2].copy_from_slice(&0x1030u16.to_be_bytes());
        let d = encode_reply(PROTOCOL_ARC, 1, OPCODE_CHANNEL_COUNT, RESULT_SUCCESS, &body);
        let c = parse_channel_count_detail(&d).unwrap();
        assert_eq!((c.tx, c.rx, c.modern_flow_authoring), (260, 520, true));
    }

    #[test]
    fn channel_count_rejects_wrong_envelope() {
        let valid = encode_reply(PROTOCOL_ARC, 0, OPCODE_CHANNEL_COUNT, RESULT_SUCCESS, &[0; 6]);
        assert!(parse_channel_count(&valid).is_ok());
        let mut wrong = valid.clone();
        wrong[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        assert!(parse_channel_count(&wrong).is_err());
        let mut wrong = valid.clone();
        wrong[0..2].copy_from_slice(&PROTOCOL_ARC_2801.to_be_bytes());
        assert!(parse_channel_count(&wrong).is_err(), "0x2801 does not carry channel counts");
        let mut wrong = valid.clone();
        wrong[6..8].copy_from_slice(&0x1002u16.to_be_bytes());
        assert!(parse_channel_count(&wrong).is_err());
        let mut failed = valid;
        failed[8..10].copy_from_slice(&0x8001u16.to_be_bytes());
        assert_eq!(parse_channel_count(&failed), Err(ProtocolError::Rejected { code: 0x8001 }));
    }

    #[test]
    fn channel_count_encoder_round_trips() {
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_CHANNEL_COUNT, RESULT_SUCCESS, &encode_channel_count_body(64, 16));
        assert_eq!(r.len(), 48, "same size as the captured AVIO reply");
        assert_eq!(parse_channel_count(&r), Ok((64, 16)));
    }
}
