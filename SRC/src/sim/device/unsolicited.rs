// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Packets the device sends unasked: the sequence counter, change
//! publications, notifications and the heartbeat.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;

impl DeviceState {
    /// Queue a bare change publication (as `conmon::encode_notification`
    /// shapes it: version 0x0724, four zero bytes).
    pub(super) fn publish(&mut self, message_type: u16) {
        let seq = self.next_seq();
        let packet = self.bare_notification(seq, message_type);
        self.outbox.push(packet);
    }

    fn bare_notification(&self, seq: u16, message_type: u16) -> Vec<u8> {
        let v = VERSION_DEVICE.to_be_bytes();
        let mut p = self.conmon_packet(seq, [v[0], v[1]], message_type, &[]);
        // conmon_packet writes 4 zero bytes after the type — exactly the
        // bare publication's tail — so nothing more to add.
        p.truncate(CONMON_HEADER);
        p
    }

    // ── Unsolicited packets ───────────────────────────────────────────────

    fn next_seq(&mut self) -> u16 {
        let s = self.notification_seq;
        self.notification_seq = self.notification_seq.wrapping_add(1).max(1);
        s
    }

    /// A conmon notification as the device multicasts it to
    /// 224.0.0.231:8702. Known types carry their real content; any other type
    /// carries an empty body.
    pub fn notification(&mut self, message_type: u16) -> Vec<u8> {
        let seq = self.next_seq();
        match message_type {
            CONMON_SAMPLE_RATE_STATUS => self.sample_rate_status(seq),
            CONMON_ENCODING_STATUS => self.encoding_status(seq),
            CONMON_CLOCK_STATUS => self.clock_status(seq),
            CONMON_AES67_STATUS => self.aes67_status(seq),
            CONMON_LOCK_STATUS => self.lock_status(seq),
            other => self.bare_notification(seq, other),
        }
    }

    /// A heartbeat as the device multicasts it to 224.0.0.233:8708 — the
    /// upstream sim's `_send_heartbeat`: start code 0xFFFE, class 0x0008,
    /// a 16-byte 0x8001 record and a 0x8002 peak record (one 0xFF byte per
    /// channel = "signal present").
    pub fn heartbeat(&mut self) -> Vec<u8> {
        let ctr = self.next_seq();
        let tx = self.tx.len();
        let rx = self.rx.len();
        let mut c = Vec::new();
        for v in [16u16, 0x8001, 4, 4, ctr, 0] {
            put16(&mut c, v);
        }
        put32(&mut c, 0);
        let peaks = tx + rx;
        let payload = (12 + peaks + 3) & !3;
        let record = 12 + payload;
        let padding = record.saturating_sub(24 + peaks);
        for v in [record as u16, 0x8002, 4, payload as u16, ctr, 0, tx as u16, 0, rx as u16, 0, 24, 0] {
            put16(&mut c, v);
        }
        c.extend(std::iter::repeat_n(0xFFu8, peaks));
        c.extend(std::iter::repeat_n(0u8, padding));
        let mut p = self.conmon_packet(ctr, [0x00, 0x08], 0x0001, &c);
        p[0..2].copy_from_slice(&0xFFFEu16.to_be_bytes());
        // class/type bytes 24..32 exactly as upstream: 00 08 00 01 10 00 00 00
        p[28] = 0x10;
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;

    #[test]
    fn heartbeat_matches_the_upstream_shape() {
        let mut s = state(2, 2);
        let hb = s.heartbeat();
        assert_eq!(rd16(&hb, 0), Some(0xFFFE));
        assert_eq!(usize::from(rd16(&hb, 2).unwrap()), hb.len());
        assert_eq!(&hb[24..32], &[0, 8, 0, 1, 0x10, 0, 0, 0]);
        assert_eq!(&hb[8..14], &s.mac);
    }
}
