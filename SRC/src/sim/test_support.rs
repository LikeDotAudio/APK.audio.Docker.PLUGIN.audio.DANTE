// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Shared test fixtures for `sim::*`: request builders and the routed
//! desk/stage pair. `#[cfg(test)]` only.

use super::wire::put16;
use super::{DeviceState, VirtualDeviceConfig};
use crate::protocol::PROTOCOL_SETTINGS;
use std::net::Ipv4Addr;

pub(super) fn req(pid: u16, txn: u16, opcode: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    put16(&mut p, pid);
    put16(&mut p, (8 + payload.len()) as u16);
    put16(&mut p, txn);
    put16(&mut p, opcode);
    p.extend_from_slice(payload);
    p
}

pub(super) fn page(start: u16) -> [u8; 8] {
    let s = start.to_be_bytes();
    [0, 0, 0, 1, s[0], s[1], 0, 0]
}

pub(super) fn state(tx: u16, rx: u16) -> DeviceState {
    DeviceState::new(&VirtualDeviceConfig::new("Sim-A", tx, rx))
}

pub(super) fn settings_req(seq: u16, suffix: u8, tail: &[u8]) -> Vec<u8> {
    let mut body = vec![0, 0, b'R', b'T', 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(b"Audinate");
    body.push(0x07);
    body.push(suffix);
    body.extend_from_slice(tail);
    let mut p = Vec::new();
    put16(&mut p, PROTOCOL_SETTINGS);
    put16(&mut p, (6 + body.len()) as u16);
    put16(&mut p, seq);
    p.extend(body);
    p
}

/// A desk routing Kick → rx 1 and 3, Snare → rx 2 from "Stage", and the
/// stage those routes were negotiated with.
pub(super) fn routed_pair(modern: bool) -> (DeviceState, DeviceState) {
    let mut desk = VirtualDeviceConfig::new("Desk", 2, 4)
        .with_subscription(1, "Kick", "Stage")
        .with_subscription(2, "Snare", "Stage")
        .with_subscription(3, "Kick", "Stage")
        .with_subscription(4, "01", "Desk"); // to itself: no network flow
    let mut stage = VirtualDeviceConfig::new("Stage", 3, 0).with_tx_names(&["Kick", "Snare", "Hat"]);
    if modern {
        desk = desk.modern_flows();
        stage = stage.modern_flows();
    }
    let mut desk = DeviceState::new(&desk);
    desk.set_address(Ipv4Addr::new(127, 0, 0, 20));
    let mut stage = DeviceState::new(&stage);
    for op in std::mem::take(&mut desk.peer_ops) {
        stage.apply_peer_op(&op);
    }
    (desk, stage)
}

pub(super) fn ask(s: &mut DeviceState, r: crate::protocol::Request) -> Vec<u8> {
    s.handle(&r.bytes).expect("an answer")
}
