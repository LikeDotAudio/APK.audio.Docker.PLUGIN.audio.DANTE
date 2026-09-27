// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The flow inventory queries: legacy (0x2729 · 0x2200 / 0x3200, paged by
//! start flow) and modern (0x2809 / 0x280F · 0x2600 / 0x3600).

use super::super::wire::envelope::{build, is_modern};
use super::super::wire::errors::malformed;
use super::super::wire::paging::{channel_query_body, page_start};
use super::super::wire::records::QUERY_TRAILER_2809;
use super::super::{ProtocolError, Request};
use super::consts::{FLOWS_PER_PAGE, OPCODE_RX_FLOW_STATUS_2809, OPCODE_RX_FLOWS, OPCODE_TX_FLOWS, OPCODE_TX_FLOWS_2809};

/// The (protocol, opcode) pairs a legacy TX flow page may arrive as.
pub(super) fn legacy_flow_ids() -> [(u16, u16); 2] {
    [(super::super::PROTOCOL_ARC_2729, OPCODE_TX_FLOWS), (super::super::PROTOCOL_ARC_2801, OPCODE_TX_FLOWS)]
}

/// `0001 <start> 0000` after the header — the legacy flow query body, from
/// flow `start` (1-based).
fn legacy_query(opcode: u16, txn: u16, start: u16) -> Request {
    build(super::super::PROTOCOL_ARC_2729, txn, opcode, &channel_query_body(start.max(1), 0))
}

/// Legacy TX flow page `page` (flow `page*16+1` first) — 0x2729 / 0x2200.
/// Devices hold at most 32 flows, so pages 0 and 1 are the useful ones.
pub fn request_tx_flows(txn: u16, page: u16) -> Request {
    legacy_query(OPCODE_TX_FLOWS, txn, page_start(page, FLOWS_PER_PAGE))
}

/// Legacy RX flow page `page` — 0x2729 / 0x3200.
pub fn request_rx_flows(txn: u16, page: u16) -> Request {
    legacy_query(OPCODE_RX_FLOWS, txn, page_start(page, FLOWS_PER_PAGE))
}

/// Legacy TX flows from flow `start` (1-based). Upstream pages by "highest
/// flow id seen + 1", not by fixed windows, so the caller needs any start.
pub fn request_tx_flows_from(txn: u16, start: u16) -> Request {
    legacy_query(OPCODE_TX_FLOWS, txn, start)
}

/// Legacy RX flows from flow `start` (1-based).
pub fn request_rx_flows_from(txn: u16, start: u16) -> Request {
    legacy_query(OPCODE_RX_FLOWS, txn, start)
}

/// Modern TX flow status (0x2600). Upstream verified only the first page.
pub fn request_tx_flows_2809(protocol_id: u16, txn: u16) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) {
        return Err(malformed("modern flow queries need ARC 0x2809 or 0x280F"));
    }
    let mut body = [0u8; 24];
    body[6..12].copy_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x01]);
    Ok(build(protocol_id, txn, OPCODE_TX_FLOWS_2809, &body))
}

/// Modern RX flow status (0x3600) from flow `start` (1-based).
pub fn request_rx_flows_2809(protocol_id: u16, txn: u16, start: u16) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) || start == 0 {
        return Err(malformed("modern rx flow queries need ARC 0x2809/0x280F and start >= 1"));
    }
    let mut body = [0u8; 24];
    body[6..8].copy_from_slice(&1u16.to_be_bytes());
    body[8..10].copy_from_slice(&start.to_be_bytes());
    if protocol_id == super::super::PROTOCOL_ARC_2809 {
        body[18..24].copy_from_slice(&QUERY_TRAILER_2809);
    }
    Ok(build(protocol_id, txn, OPCODE_RX_FLOW_STATUS_2809, &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::test_support::hex;
    use crate::protocol::{PROTOCOL_ARC_2729, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F};

    #[test]
    fn request_bytes_match_shipping_controller() {
        assert_eq!(request_tx_flows(7, 0).bytes, hex("27290010 0007 2200 0000 0001 0001 0000"));
        assert_eq!(&request_tx_flows(7, 1).bytes[12..14], &[0, 17]);
        assert_eq!(request_rx_flows(0x033a, 0).bytes, hex("27290010 033a 3200 0000 0001 0001 0000"));
        assert_eq!(
            request_tx_flows_2809(PROTOCOL_ARC_2809, 0x292c).unwrap().bytes,
            hex("28090022292c26000000000000000000000100010001000000000000000000000000")
        );
        assert_eq!(
            request_rx_flows_2809(PROTOCOL_ARC_2809, 0x2856, 1).unwrap().bytes,
            hex("28090022285636000000000000000000000100010000000000000000830283060310")
        );
        assert_eq!(
            request_rx_flows_2809(PROTOCOL_ARC_2809, 0x2857, 16).unwrap().bytes,
            hex("28090022285736000000000000000000000100100000000000000000830283060310")
        );
        // captured subscription/rx_flow_status_request.bin
        assert_eq!(
            request_rx_flows_2809(PROTOCOL_ARC_2809, 0x3b90, 1).unwrap().bytes,
            hex("280900223b9036000000000000000000000100010000000000000000830283060310")
        );
        assert!(request_rx_flows_2809(PROTOCOL_ARC_2729, 1, 1).is_err());
        assert!(request_tx_flows_2809(PROTOCOL_ARC_2729, 1).is_err());
        assert!(request_rx_flows_2809(PROTOCOL_ARC_280F, 1, 0).is_err());
    }
}
