// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! ARC and CMC request → opcode → body + result code. The router, nothing else.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;
use crate::protocol::{
    DEVICE_SETTINGS_PORT, PROTOCOL_CMC, RESULT_ERROR, RESULT_FRONTEND_UNAVAILABLE, RESULT_MORE_PAGES,
    RESULT_SUCCESS,
};
use super::info::{property_directory_body, valid_device_name};

impl DeviceState {
    // ── ARC ────────────────────────────────────────────────────────────────

    pub(super) fn handle_arc(&mut self, pid: u16, opcode: u16, data: &[u8]) -> Vec<u8> {
        let txn = rd16(data, 4).unwrap_or(0);
        let ok = |body: Vec<u8>| arc_reply(pid, txn, opcode, RESULT_SUCCESS, &body);
        match opcode {
            OP_CHANNEL_COUNT => ok(self.channel_count_body()),
            OP_DEVICE_NAME => {
                let mut body = self.name.as_bytes().to_vec();
                body.push(0);
                ok(body)
            }
            OP_DEVICE_NAME_SET => {
                // [0,0] then a NUL-terminated name at 10; no name = reset.
                let name = cstr(data, 10).unwrap_or_default();
                if name.is_empty() {
                    self.name = self.default_name.clone();
                } else if name.len() > NAME_MAX || !valid_device_name(&name) {
                    return arc_reply(pid, txn, opcode, RESULT_ERROR, &[]);
                } else {
                    self.name = name;
                }
                self.publish(CONMON_PROPERTY_CHANGE);
                ok(Vec::new())
            }
            OP_DEVICE_INFO => ok(self.device_info_body()),
            OP_DEVICE_SETTINGS => ok(self.settings_body()),
            OP_DEVICE_SETTINGS_SET => match self.apply_settings(data) {
                Some(body) => {
                    self.publish(CONMON_PROPERTY_CHANGE);
                    ok(body)
                }
                None => arc_reply(pid, txn, opcode, RESULT_FRONTEND_UNAVAILABLE, &[]),
            },
            OP_PROPERTY_DIRECTORY => ok(property_directory_body()),
            OP_TX_CHANNELS => {
                let (start, _) = page_query(data);
                let (body, more) = self.tx_info_page(start);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_CHANNEL_NAMES => {
                let (start, end) = page_query(data);
                let (body, more) = self.tx_names_page(start, end);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_RX_CHANNELS => {
                let (start, _) = page_query(data);
                let (body, more) = self.rx_page(start);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_CHANNEL_NAME_SET | OP_RX_CHANNEL_NAME_SET => {
                if self.apply_channel_name(opcode, data) {
                    self.publish(if opcode == OP_TX_CHANNEL_NAME_SET {
                        CONMON_TX_LABEL_CHANGE
                    } else {
                        CONMON_RX_CHANNEL_CHANGE
                    });
                    ok(Vec::new())
                } else {
                    arc_reply(pid, txn, opcode, RESULT_ERROR, &[])
                }
            }
            OP_SUBSCRIPTION_ADD => {
                self.apply_subscribe(data);
                self.publish(CONMON_RX_CHANNEL_CHANGE);
                if self.rebuild_rx_flows() {
                    self.publish(CONMON_RX_FLOW_CHANGE);
                }
                ok(Vec::new())
            }
            OP_SUBSCRIPTION_REMOVE => {
                self.apply_unsubscribe(data);
                self.publish(CONMON_RX_CHANNEL_CHANGE);
                if self.rebuild_rx_flows() {
                    self.publish(CONMON_RX_FLOW_CHANGE);
                }
                ok(Vec::new())
            }
            // Flows: a legacy sim answers only the legacy queries, a modern
            // one only the modern — see `VirtualDeviceConfig::modern_flows`.
            // (The upstream sim answers an empty `[2, 0]`; these carry the
            // flows routing actually made.)
            OP_TX_FLOWS | OP_RX_FLOWS if self.modern_flows.is_none() => {
                let start = rd16(data, 12).unwrap_or(1).max(1);
                let (body, more) = if opcode == OP_TX_FLOWS {
                    self.legacy_tx_flow_page(start)
                } else {
                    self.legacy_rx_flow_page(start)
                };
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_FLOWS_MODERN if self.modern_flows == Some(pid) => ok(self.modern_tx_flow_body()),
            OP_RX_FLOWS_MODERN if self.modern_flows == Some(pid) => {
                let start = rd16(data, 18).unwrap_or(1).max(1);
                let (body, more) = self.modern_rx_flow_page(pid, start);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_FLOW_LABELS => ok(vec![0x02, 0x00]),
            OP_RX_PORT_RANGES => ok(vec![0x38, 0x00, 0x38, 0xFD, 0x38, 0xFE, 0x38, 0xFF]),
            // Unimplemented: say so at once rather than make the controller
            // wait out a timeout. 0x0030 is what firmware answers for an
            // operation its front end does not offer.
            _ => arc_reply(pid, txn, opcode, RESULT_FRONTEND_UNAVAILABLE, &[]),
        }
    }

    // ── CMC (0x1200 on 8800) ───────────────────────────────────────────────

    /// CMC registration (0x1001): the upstream sim's advertisement answer —
    /// device id, then the settings endpoint.
    pub(super) fn handle_cmc(&mut self, data: &[u8]) -> Vec<u8> {
        let txn = rd16(data, 4).unwrap_or(0);
        let opcode = rd16(data, 6).unwrap_or(0);
        let mut body = vec![0, 0];
        body.extend_from_slice(&self.mac);
        body.extend_from_slice(&[0, 0]);
        put16(&mut body, 1);
        put16(&mut body, 0);
        body.extend_from_slice(&[127, 0, 0, 1]);
        put16(&mut body, DEVICE_SETTINGS_PORT);
        put16(&mut body, 0);
        arc_reply(PROTOCOL_CMC, txn, opcode, RESULT_SUCCESS, &body)
    }
}
