// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Multicast flow allocation and removal: the modern (0x2601 / 0x2602) and
//! legacy (0x2201 / 0x2202) requests, the allocation ack, and — the other end
//! of the same layout — decoding a create request on the simulator side.

use super::super::bytes::{read_u16, read_u32};
use super::super::wire::envelope::{build, expect, request_ids};
use super::super::wire::errors::malformed;
use super::super::wire::records::MEDIA_TYPE_AUDIO;
use super::super::{ProtocolError, Request};
use super::consts::{
    CREATE_MEDIA_LOCAL_ID_2809, CREATE_OPTIONS_2809, FLOW_TYPE_MULTICAST, MAX_MODERN_FLOW_PACKET, OPCODE_CREATE_TX_FLOW,
    OPCODE_CREATE_TX_FLOW_2809, OPCODE_DELETE_TX_FLOW, OPCODE_DELETE_TX_FLOW_2809,
};
use super::segments::Segments;
use crate::model::{Direction, Flow};

/// One or more channels, none zero, none repeated.
fn validate_channels(channels: &[u16]) -> Result<(), ProtocolError> {
    if channels.is_empty() || channels.contains(&0) {
        return Err(malformed("a flow needs one or more nonzero channels"));
    }
    for (i, c) in channels.iter().enumerate() {
        if channels[..i].contains(c) {
            return Err(malformed("a flow names each channel once"));
        }
    }
    Ok(())
}

/// Create a native multicast TX flow carrying `channels` (in slot order);
/// the DEVICE allocates the flow id (0x2809 / 0x2601, captured Dante
/// Controller form, options 0x0001, media-local id 2). Read the id back with
/// `parse_create_multicast_flow`, then re-read the TX flows.
pub fn request_create_multicast_flow(txn: u16, channels: &[u16]) -> Result<Request, ProtocolError> {
    request_create_multicast_flow_2809(txn, channels, CREATE_OPTIONS_2809, CREATE_MEDIA_LOCAL_ID_2809)
}

/// The 2.8.9 allocation with explicit options word (0, 0x0001 or 0x0071 —
/// the ones seen succeed) and media-local id. Port of upstream
/// `build_create_multicast_flow_2809`, native transport, no name.
pub fn request_create_multicast_flow_2809(
    txn: u16,
    channels: &[u16],
    options: u16,
    media_local_id: u16,
) -> Result<Request, ProtocolError> {
    if ![0, 0x0001, 0x0071].contains(&options) {
        return Err(malformed("unverified flow request options word"));
    }
    if media_local_id == 0 {
        return Err(malformed("media-local flow id must be nonzero"));
    }
    validate_channels(channels)?;
    let n = channels.len();
    let record_words = 41 + n;
    let record_len = 82 + 2 * n;
    if record_words > 127 || 20 + record_len > MAX_MODERN_FLOW_PACKET {
        return Err(malformed("too many channels for one flow"));
    }
    let mut body = Vec::with_capacity(10 + record_len);
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&options.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&0x0101u16.to_be_bytes());
    body.extend_from_slice(&0x0014u16.to_be_bytes()); // record pointer
    let start = body.len();
    body.resize(start + record_len, 0);
    let r = &mut body[start..];
    r[0..2].copy_from_slice(&[22, record_words as u8]);
    r[6..8].copy_from_slice(&MEDIA_TYPE_AUDIO.to_be_bytes());
    r[8..10].copy_from_slice(&media_local_id.to_be_bytes());
    r[12..16].copy_from_slice(&2u32.to_be_bytes()); // native multicast flags
    r[44..46].copy_from_slice(&[10, (19 + n) as u8]);
    r[52..54].copy_from_slice(&1u16.to_be_bytes()); // native transport
    r[64..66].copy_from_slice(&[4, (9 + n) as u8]);
    r[72..74].copy_from_slice(&[(3 + n) as u8, (5 + n) as u8]);
    r[74..76].copy_from_slice(&(n as u16).to_be_bytes());
    for (i, c) in channels.iter().enumerate() {
        r[76 + 2 * i..78 + 2 * i].copy_from_slice(&c.to_be_bytes());
    }
    let five = 78 + 2 * n;
    r[five..five + 2].copy_from_slice(&[2, 0]); // frames per packet 0 = default
    Ok(build(super::super::PROTOCOL_ARC_2809, txn, OPCODE_CREATE_TX_FLOW_2809, &body))
}

/// Legacy multicast flow creation in a caller-chosen `slot` (1–32) on the
/// 0x2729/0x2801 flow protocol. Port of upstream `build_create_tx_flow`.
pub fn request_create_multicast_flow_legacy(protocol_id: u16, txn: u16, slot: u16, channels: &[u16]) -> Result<Request, ProtocolError> {
    if protocol_id != super::super::PROTOCOL_ARC_2729 && protocol_id != super::super::PROTOCOL_ARC_2801 {
        return Err(malformed("legacy flow creation needs 0x2729 or 0x2801"));
    }
    if !(1..=32).contains(&slot) {
        return Err(malformed("flow slot must be 1-32"));
    }
    validate_channels(channels)?;
    if 10 + 46 + 2 * channels.len() > usize::from(u16::MAX) {
        return Err(malformed("too many channels for one flow"));
    }
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&0x0101u16.to_be_bytes());
    body.extend_from_slice(&0x0010u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&slot.to_be_bytes());
    body.extend_from_slice(&FLOW_TYPE_MULTICAST.to_be_bytes());
    body.extend_from_slice(&[0; 10]);
    body.extend_from_slice(&(channels.len() as u16).to_be_bytes());
    for c in channels {
        body.extend_from_slice(&c.to_be_bytes());
    }
    let trailer = (10 + body.len() + 4) as u16;
    body.extend_from_slice(&trailer.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00, 0x0a, 0x00]);
    body.extend_from_slice(&[0; 14]);
    body.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    Ok(build(protocol_id, txn, OPCODE_CREATE_TX_FLOW, &body))
}

/// Legacy delete of TX flow `flow_id` (0x2729 / 0x2202). Ids outside 1–32
/// are sent as asked; the device refuses them.
pub fn request_delete_flow(txn: u16, flow_id: u16) -> Request {
    let mut body = [0u8; 6];
    body[0..2].copy_from_slice(&1u16.to_be_bytes());
    body[4..6].copy_from_slice(&flow_id.to_be_bytes());
    build(super::super::PROTOCOL_ARC_2729, txn, OPCODE_DELETE_TX_FLOW, &body)
}

/// Modern delete (0x2809 / 0x2602). Upstream verified the layout for flow
/// id 2 only (the id every captured allocation got), so others are refused.
pub fn request_delete_flow_2809(txn: u16, flow_id: u16) -> Result<Request, ProtocolError> {
    if flow_id != 2 {
        return Err(malformed("ARC 0x2809 delete is verified for flow 2 only"));
    }
    let mut body = [0u8; 24];
    body[6..8].copy_from_slice(&1u16.to_be_bytes());
    body[8..10].copy_from_slice(&3u16.to_be_bytes());
    body[12..14].copy_from_slice(&flow_id.to_be_bytes());
    Ok(build(super::super::PROTOCOL_ARC_2809, txn, OPCODE_DELETE_TX_FLOW_2809, &body))
}

/// The device's answer to `request_create_multicast_flow`: the allocated
/// flow (id, channels). Rate/encoding may be absent — this is an
/// allocation acknowledgement, not an inventory; re-read the TX flows.
pub fn parse_create_multicast_flow(bytes: &[u8]) -> Result<Flow, ProtocolError> {
    let env = expect(bytes, &[(super::super::PROTOCOL_ARC_2809, OPCODE_CREATE_TX_FLOW_2809)])?;
    if env.result_code != super::super::RESULT_SUCCESS {
        return Err(ProtocolError::Rejected { code: env.result_code });
    }
    if read_u16(bytes, 16) != Some(0x0101) || read_u16(bytes, 18) != Some(32) {
        return Err(malformed("flow allocation reply has no record at 32"));
    }
    let g = Segments::walk(bytes, 32)?;
    if g.starts.len() != 5 || g.end + 2 != bytes.len() {
        return Err(malformed("flow allocation record has an unexpected shape"));
    }
    let field = |off: usize| g.u16(bytes, 0, off).ok_or_else(|| malformed("flow segment too short"));
    let id = field(2)?;
    if !(1..=32).contains(&id) || field(6)? != MEDIA_TYPE_AUDIO || field(8)? == 0 || field(14)? != FLOW_TYPE_MULTICAST {
        return Err(malformed("flow allocation is not an audio multicast flow"));
    }
    let channels = g.slots(bytes)?;
    if validate_channels(&channels).is_err() {
        return Err(malformed("flow allocation names no usable channels"));
    }
    let format_at = usize::from(field(22)?);
    let rate = read_u32(bytes, format_at).filter(|_| format_at + 8 <= 32).unwrap_or(0);
    let enc = read_u32(bytes, format_at + 4).filter(|_| format_at + 8 <= 32).unwrap_or(0);
    Ok(Flow {
        id,
        direction: Direction::Tx,
        multicast: true,
        address: None,
        port: None,
        channels,
        sample_rate: (rate != 0).then_some(rate),
        encoding: u8::try_from(enc).ok().filter(|e| *e != 0),
        latency_us: None,
        peer: None,
    })
}

/// Decode a create request (legacy 0x2201 or modern 0x2601) into the
/// channels it asks for — what a virtual device needs to allocate a flow.
pub fn parse_create_multicast_flow_request(bytes: &[u8]) -> Result<Vec<u16>, ProtocolError> {
    let (protocol_id, opcode) = request_ids(bytes)?;
    let (count_at, list_at) = match (protocol_id, opcode) {
        (super::super::PROTOCOL_ARC_2809, OPCODE_CREATE_TX_FLOW_2809) => (20 + 74, 20 + 76),
        (super::super::PROTOCOL_ARC_2729 | super::super::PROTOCOL_ARC_2801, OPCODE_CREATE_TX_FLOW) => (30, 32),
        _ => return Err(ProtocolError::Unexpected { protocol_id, opcode }),
    };
    let count = usize::from(read_u16(bytes, count_at).ok_or(ProtocolError::Truncated { needed: count_at + 2, got: bytes.len() })?);
    let channels: Vec<u16> = (0..count)
        .map(|i| read_u16(bytes, list_at + 2 * i).ok_or(ProtocolError::Truncated { needed: list_at + 2 * i + 2, got: bytes.len() }))
        .collect::<Result<_, _>>()?;
    validate_channels(&channels)?;
    Ok(channels)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::test_support::hex;
    use crate::protocol::{PROTOCOL_ARC_2729, PROTOCOL_ARC_2809};

    #[test]
    fn create_and_delete_match_captures() {
        for (channels, options, txn, expected) in [
            (vec![1u16, 2], 0x0071u16, 0x15e0u16, "2809006a15e02601000000000071000001010014162b0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a15000000000000000100000000000000000000040b0000000000000507000200010002000002000000"),
            (vec![2], 0x0071, 0x1600, "2809006816002601000000000071000001010014162a0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a14000000000000000100000000000000000000040a000000000000040600010002000002000000"),
            (vec![1, 2], 0x0001, 0x171d, "2809006a171d2601000000000001000001010014162b0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a15000000000000000100000000000000000000040b0000000000000507000200010002000002000000"),
        ] {
            let r = request_create_multicast_flow_2809(txn, &channels, options, 2).unwrap();
            assert_eq!(r.bytes, hex(expected));
            assert_eq!(parse_create_multicast_flow_request(&r.bytes).unwrap(), channels);
        }
        assert_eq!(request_create_multicast_flow(0x171d, &[1, 2]).unwrap().bytes, hex("2809006a171d2601000000000001000001010014162b0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a15000000000000000100000000000000000000040b0000000000000507000200010002000002000000"));
        for bad in [vec![], vec![0], vec![1, 1]] {
            assert!(request_create_multicast_flow(1, &bad).is_err());
        }
        assert!(request_create_multicast_flow(1, &(1..=87).collect::<Vec<_>>()).is_err());
        assert!(request_create_multicast_flow(1, &(1..=86).collect::<Vec<_>>()).is_ok());
        assert!(request_create_multicast_flow_2809(1, &[1], 2, 2).is_err());

        let ack = hex("2809006e15e0260100010000000000000101002032006e040000000000000018142700020000000300020000000000020000000000140018000f424000000000000000000000000008130000000000000001000000000000040b0000000000000507000200010002000002000010");
        let created = parse_create_multicast_flow(&ack).unwrap();
        assert_eq!((created.id, created.multicast), (2, true));
        assert_eq!(created.channels, vec![1, 2]);

        let legacy = request_create_multicast_flow_legacy(PROTOCOL_ARC_2729, 0, 1, &[1, 2]).unwrap();
        let mut expected = hex("2729003c00002201 0000 0101 0010 0000 0001 0002");
        expected.extend_from_slice(&[0; 10]);
        expected.extend_from_slice(&[0, 2, 0, 1, 0, 2, 0, 0x28, 0, 0, 0x0a, 0]);
        expected.extend_from_slice(&[0; 14]);
        expected.extend_from_slice(&[0, 1, 0, 0]);
        assert_eq!(legacy.bytes, expected);
        assert_eq!(parse_create_multicast_flow_request(&legacy.bytes).unwrap(), vec![1, 2]);
        assert!(request_create_multicast_flow_legacy(PROTOCOL_ARC_2809, 0, 1, &[1]).is_err());
        assert!(request_create_multicast_flow_legacy(PROTOCOL_ARC_2729, 0, 33, &[1]).is_err());

        assert_eq!(request_delete_flow(0, 3).bytes, hex("27290010 0000 2202 0000 0001 0000 0003"));
        assert_eq!(
            request_delete_flow_2809(0x1602, 2).unwrap().bytes,
            hex("28090022160226020000000000000000 0001 0003 0000 0002 00000000000000000000")
        );
        assert!(request_delete_flow_2809(0x1602, 1).is_err());
    }

    #[test]
    fn creation_ack_rejects_malformed() {
        let ack = hex("2809006e15e0260100010000000000000101002032006e040000000000000018142700020000000300020000000000020000000000140018000f424000000000000000000000000008130000000000000001000000000000040b0000000000000507000200010002000002000010");
        for len in 0..ack.len() {
            assert!(parse_create_multicast_flow(&ack[..len]).is_err());
        }
        for at in 10..ack.len() {
            let mut b = ack.clone();
            b[at] ^= 0x5a;
            let _ = parse_create_multicast_flow(&b);
        }
    }
}
