// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Settings/conmon requests (0xFFFF + "Audinate") and the status packets
//! they answer — and publish — with.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;
use crate::protocol::PROTOCOL_SETTINGS;

impl DeviceState {
    // ── Conmon / settings (0xFFFF + "Audinate") ────────────────────────────

    /// Settings/conmon requests. Each answers unicast (so a request/reply
    /// controller works) AND queues the publication a real device would
    /// multicast (so a send-and-listen controller works — see `outbox`).
    pub(super) fn handle_conmon(&mut self, message_type: u16, data: &[u8]) -> Option<Vec<u8>> {
        let seq = rd16(data, 4).unwrap_or(0);
        let reply = match message_type {
            CONMON_IDENTIFY => {
                self.identify_count += 1;
                // Captured from an AVIO: message 0x0062, version 0x0738.
                self.conmon_packet(seq, [0x07, 0x38], CONMON_IDENTIFY_ACK, &[])
            }
            CONMON_SAMPLE_RATE_CONTROL => {
                let (mode, value) = (rd32(data, 32)?, rd32(data, 36)?);
                if mode == 1 && self.supported_sample_rates.contains(&value) {
                    self.sample_rate = value;
                }
                self.sample_rate_status(seq)
            }
            CONMON_ENCODING_CONTROL => {
                let (mode, value) = (rd32(data, 32)?, rd32(data, 36)?);
                if mode == 1 {
                    if let Ok(v) = u8::try_from(value) {
                        if self.supported_encodings.contains(&v) {
                            self.encoding = v;
                        }
                    }
                }
                self.encoding_status(seq)
            }
            CONMON_CLOCK_CONFIG => {
                // record at 24: rev, 0x0021, 100u32, primary flags @32, preferred @36
                let flags = rd16(data, 32).unwrap_or(0);
                if flags & 2 != 0 {
                    self.preferred_leader = data.get(36).copied().unwrap_or(0) == 1;
                }
                self.clock_status(seq)
            }
            CONMON_AES67_SET => {
                // tail: 00 00 00 64 | 00 01 present | 00 0x enabled
                if rd16(data, 32) == Some(1) {
                    self.aes67 = rd16(data, 34) == Some(1);
                }
                self.aes67_status(seq)
            }
            CONMON_LOCK_QUERY => self.lock_status(seq),
            CONMON_BOARD_QUERY => self.conmon_packet(seq, [0x07, 0x2A], CONMON_BOARD_INFO, &self.board_info()),
            CONMON_PRODUCT_QUERY => self.conmon_packet(seq, [0x07, 0x2A], CONMON_PRODUCT_INFO, &self.product_info()),
            _ => return None,
        };
        self.outbox.push(reply.clone());
        Some(reply)
    }

    /// Lock status (0x1009): record at 24 is exactly 24 bytes — state @8
    /// (0 = unlocked), status @10, holder count @12, id width 8 @14, table
    /// pointer @16 (0 when no holders). The sim is never locked.
    pub fn lock_status(&self, seq: u16) -> Vec<u8> {
        let mut c = vec![0u8; 16];
        c[6..8].copy_from_slice(&8u16.to_be_bytes());
        self.conmon_packet(seq, [0x07, 0x24], CONMON_LOCK_STATUS, &c)
    }

    /// A conmon packet: FFFF, length, seq, 0, MAC + 0000 (device id),
    /// "Audinate", 2-byte class, message type, 4 zero bytes, content @32.
    pub fn conmon_packet(&self, seq: u16, class: [u8; 2], message_type: u16, content: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(CONMON_HEADER + content.len());
        put16(&mut p, PROTOCOL_SETTINGS);
        put16(&mut p, (CONMON_HEADER + content.len()) as u16);
        put16(&mut p, seq);
        put16(&mut p, 0);
        p.extend_from_slice(&self.mac);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(b"Audinate");
        p.extend_from_slice(&class);
        put16(&mut p, message_type);
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(content);
        p
    }

    /// Configurable-value status (0x0080 / 0x0082): the upstream sim's
    /// `_build_audio_capability_status_packet` content.
    fn capability_status(&self, seq: u16, message_type: u16, current: u32, supported: &[u32]) -> Vec<u8> {
        let mut c = Vec::new();
        put16(&mut c, 0x0018);
        put16(&mut c, supported.len() as u16);
        put32(&mut c, current);
        put32(&mut c, 0);
        put32(&mut c, 0x0002_0000);
        for v in supported {
            put32(&mut c, *v);
        }
        self.conmon_packet(seq, [0x07, 0x24], message_type, &c)
    }

    pub fn sample_rate_status(&self, seq: u16) -> Vec<u8> {
        self.capability_status(seq, CONMON_SAMPLE_RATE_STATUS, self.sample_rate, &self.supported_sample_rates)
    }

    pub fn encoding_status(&self, seq: u16) -> Vec<u8> {
        let supported: Vec<u32> = self.supported_encodings.iter().map(|e| u32::from(*e)).collect();
        self.capability_status(seq, CONMON_ENCODING_STATUS, u32::from(self.encoding), &supported)
    }

    /// PTP clock status (0x0020), record revision 0x072A as the upstream sim
    /// sends it: clock state 3 (disciplined) @8, servo 3 (synchronized) @10,
    /// source 0 (internal) @12, preferred leader @14, stratum @15, the
    /// device's own PTPv1 UUID (its MAC) @0x14, one base port @0x30 whose
    /// state is 6 (master = leader) or 9 (slave = follower).
    pub fn clock_status(&self, seq: u16) -> Vec<u8> {
        // content = record from byte 8 on (bytes 0..8 of the record are the
        // class/type/zero words conmon_packet writes).
        let mut c = vec![0u8; 120];
        c[0..8].copy_from_slice(&[0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x9F]);
        c[6] = u8::from(self.preferred_leader);
        c[12..18].copy_from_slice(&self.mac); // record 0x14
        let leader_mac = if self.clock_leader { self.mac } else { [0x02, 0, 0, 0, 0, 1] };
        c[20..26].copy_from_slice(&leader_mac); // record 0x1c master
        c[28..34].copy_from_slice(&leader_mac); // record 0x24 grandmaster
        c[36..38].copy_from_slice(&1u16.to_be_bytes()); // record 0x2c port count
        let state: u16 = if self.clock_leader { 6 } else { 9 };
        c[40..42].copy_from_slice(&state.to_be_bytes()); // record 0x30 port 0
        self.conmon_packet(seq, [0x07, 0x2A], CONMON_CLOCK_STATUS, &c)
    }

    pub fn aes67_status(&self, seq: u16) -> Vec<u8> {
        // one state byte @0x21: bit 0 running now, bit 1 configured
        let mut c = vec![0u8; 4];
        c[1] = u8::from(self.aes67) | (u8::from(self.aes67) << 1);
        self.conmon_packet(seq, [0x07, 0x2A], CONMON_AES67_STATUS, &c)
    }

    fn board_info(&self) -> Vec<u8> {
        let mut c = vec![0u8; 200];
        c[0..4].copy_from_slice(&[4, 1, 0, 6]);
        c[4..8].copy_from_slice(&[4, 1, 0, 3]);
        c[0x16] = 0x10;
        c[0x23] = 2;
        c[0x27] = 1;
        c[0x28..0x2C].copy_from_slice(&[1, 0, 0, 0]);
        c[0xBB] = 0x1F;
        let board = self.name.as_bytes();
        let n = board.len().min(8);
        c[12..12 + n].copy_from_slice(&board[..n]);
        c[0x38..0x38 + n].copy_from_slice(&board[..n]);
        c
    }

    fn product_info(&self) -> Vec<u8> {
        let mut c = vec![0u8; 336];
        let mf = self.manufacturer.as_bytes();
        let model = self.model.as_bytes();
        let board = self.name.as_bytes();
        c[0..mf.len().min(8)].copy_from_slice(&mf[..mf.len().min(8)]);
        c[8..8 + board.len().min(8)].copy_from_slice(&board[..board.len().min(8)]);
        c[0x2C..0x2C + mf.len().min(16)].copy_from_slice(&mf[..mf.len().min(16)]);
        c[0xAC..0xAC + model.len().min(16)].copy_from_slice(&model[..model.len().min(16)]);
        c[0x1C..0x20].copy_from_slice(&[0, 1, 0, 0]);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;

    /// Upstream `build_set_sample_rate(96000)` / `build_identify`.
    #[test]
    fn sample_rate_and_identify_over_settings() {
        let mut s = state(1, 1);
        let mut tail = vec![0x00, 0x81, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01];
        tail.extend_from_slice(&96_000u32.to_be_bytes());
        let r = s.handle(&settings_req(0x44, 0x27, &tail)).unwrap();
        assert_eq!(s.sample_rate, 96_000);
        assert_eq!(rd16(&r, 4), Some(0x44), "sequence echoed for the transport");
        assert_eq!(rd16(&r, 26), Some(CONMON_SAMPLE_RATE_STATUS));
        assert_eq!(rd32(&r, 36), Some(96_000));
        assert_eq!(usize::from(rd16(&r, 2).unwrap()), r.len());

        let r = s.handle(&settings_req(0x45, 0x31, &[0x00, 0x63, 0x00, 0x00, 0x00, 0x64])).unwrap();
        assert_eq!(s.identify_count, 1);
        assert_eq!(&r[16..24], b"Audinate");
    }
}
