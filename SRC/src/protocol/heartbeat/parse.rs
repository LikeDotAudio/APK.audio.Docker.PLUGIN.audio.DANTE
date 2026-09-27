// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `parse_heartbeat`: envelope → identity → fold each record → finish.

use super::consts::*;
use super::envelope::{Record, records};
use super::health::FlowTable;
use super::identity::{eui_of, hex_id, mac_from_eui64};
use super::records::{clock_offset, flow_latency, interface_traffic, late_packets, signal_presence};
use super::{Heartbeat, SignalPresence};
use crate::protocol::ProtocolError;
use crate::protocol::bytes::read_u16;

/// Decode one heartbeat datagram. Fails only on a broken envelope or record
/// chain; every malformed record inside is dropped whole.
pub fn parse_heartbeat(data: &[u8]) -> Result<Heartbeat, ProtocolError> {
    let recs = records(data)?;
    let mut hb = identify(data);
    let mut flows = FlowTable::new();
    for rec in recs {
        apply(&mut hb, &mut flows, rec);
    }
    finish(&mut hb, flows);
    Ok(hb)
}

/// Sequence number and sender identity from the 32-byte header.
fn identify(data: &[u8]) -> Heartbeat {
    let eui = eui_of(data);
    Heartbeat {
        sequence: read_u16(data, 4).unwrap_or(0),
        device_id: eui.as_ref().map(hex_id),
        mac: eui.as_ref().and_then(mac_from_eui64),
        ..Heartbeat::default()
    }
}

/// Fold one record in. Unknown types are skipped; a malformed known record
/// changes nothing (except that a bad flow vector voids all flow health).
fn apply(hb: &mut Heartbeat, flows: &mut FlowTable, rec: Record<'_>) {
    match rec.record_type {
        RECORD_INTERFACE_TRAFFIC => {
            if let Some(list) = interface_traffic(rec.bytes) {
                hb.interfaces = list; // last valid record wins
            }
        }
        RECORD_CLOCK_OFFSET => {
            if let Some(ppb) = clock_offset(rec.bytes) {
                hb.clock_offset_ppb = Some(ppb);
            }
        }
        RECORD_SIGNAL_PRESENCE => {
            if let Some(chs) = signal_presence(rec.bytes) {
                hb.signal_raw.extend(chs);
            }
        }
        RECORD_FLOW_LATENCY => flows.latency(flow_latency(rec.bytes)),
        RECORD_LATE_PACKETS => flows.late_packets(late_packets(rec.bytes)),
        _ => {}
    }
}

/// Health only when whole and identified; `signal` derived from `signal_raw`.
fn finish(hb: &mut Heartbeat, flows: FlowTable) {
    hb.health = flows.finish(hb.device_id.is_some());
    hb.signal = hb
        .signal_raw
        .iter()
        .filter_map(|(d, ch, raw)| SignalPresence::classify(*raw).has_signal().map(|s| (*d, *ch, s)))
        .collect();
}
