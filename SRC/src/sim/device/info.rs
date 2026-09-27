// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Device identity and settings bodies: 0x1000, 0x1003, 0x1100/0x1101,
//! 0x1102, and the device-name rule.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;

impl DeviceState {
    /// 0x1000 body: capability word, tx, rx, then the fixed tail the upstream
    /// sim sends (the parser reads tx at absolute 12, rx at 14).
    pub(super) fn channel_count_body(&self) -> Vec<u8> {
        let tx = self.tx.len() as u16;
        let rx = self.rx.len() as u16;
        let modern = self.modern_flows.is_some() && self.advertise_flow_generation;
        let mut b = Vec::new();
        put16(&mut b, 0x0030 | if modern { CAPABILITY_MODERN_FLOWS } else { 0 });
        put16(&mut b, tx);
        put16(&mut b, rx);
        for v in [4u16, 8, 8, 32, 32, tx.saturating_add(rx), 1, 1] {
            put16(&mut b, v);
        }
        b.extend_from_slice(&[0; 12]);
        b
    }

    /// 0x1003 body: 34 bytes of pointers/fixed words, then strings. Pointer
    /// layout from the upstream sim: @6 model/board, @8 revision, @12 friendly
    /// hostname, @14 factory hostname, @16 friendly again, @30 0x2729.
    pub(super) fn device_info_body(&self) -> Vec<u8> {
        const FIXED: usize = 34;
        let base = HEADER + FIXED;
        let model_id = z(&self.model_id);
        let revision = z(&self.software_version);
        let friendly = z(&self.name);
        let factory = z(&self.default_name);
        let p_model = base;
        let p_rev = p_model + model_id.len();
        let p_friendly = p_rev + revision.len();
        let p_factory = p_friendly + friendly.len();
        let mut b = vec![0u8; FIXED];
        set16(&mut b, 6, p_model as u16);
        set16(&mut b, 8, p_rev as u16);
        set16(&mut b, 10, 0x0500);
        set16(&mut b, 12, p_friendly as u16);
        set16(&mut b, 14, p_factory as u16);
        set16(&mut b, 16, p_friendly as u16);
        set16(&mut b, 30, 0x2729);
        b.extend(model_id);
        b.extend(revision);
        b.extend(friendly);
        b.extend(factory);
        b
    }

    /// 0x1100 body: [2, count] then (info code, value pointer) records, then
    /// u32 values — the layout `parse_device_settings` walks.
    pub(super) fn settings_body(&self) -> Vec<u8> {
        let settings = [
            (0x8020u16, self.sample_rate),
            (0x8204, 1_000_000),
            (0x8205, self.latency_ns),
            (0x8301, self.latency_ns),
            (0x8302, 21_333_334),
            (0x8306, 150_000),
        ];
        let first_value = HEADER + 2 + settings.len() * 4;
        let mut b = vec![2, settings.len() as u8];
        for (i, (code, _)) in settings.iter().enumerate() {
            put16(&mut b, *code);
            put16(&mut b, (first_value + i * 4) as u16);
        }
        for (_, v) in settings {
            put32(&mut b, v);
        }
        b
    }

    /// 0x1101: latency write. Walk the (info code, pointer) records the
    /// request carries (`LATENCY_SET_PREAMBLE` upstream); 0x8205 configured
    /// and 0x8301 active must agree, as the upstream sim insists.
    pub(super) fn apply_settings(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let count = usize::from(*data.get(11)?);
        let (mut configured, mut active) = (None, None);
        for i in 0..count {
            let at = 12 + i * 4;
            let code = rd16(data, at)?;
            let ptr = usize::from(rd16(data, at + 2)?);
            match code {
                0x8205 => configured = Some(rd32(data, ptr)?),
                0x8301 => active = Some(rd32(data, ptr)?),
                _ => {}
            }
        }
        let configured = configured?;
        if active.is_some_and(|a| a != configured) {
            return None;
        }
        self.latency_ns = configured;
        let mut b = vec![4, 4];
        for v in [0x8205u16, 28, 0x0211, 4, 0x8301, 32, 0x0310, 4] {
            put16(&mut b, v);
        }
        put32(&mut b, configured);
        put32(&mut b, configured);
        Some(b)
    }
}

pub(super) fn valid_device_name(name: &str) -> bool {
    !name.starts_with('-')
        && !name.ends_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub(super) fn property_directory_body() -> Vec<u8> {
    let props: [(u16, u16); 6] =
        [(0x8020, 1), (0x8204, 3), (0x8205, 3), (0x8301, 3), (0x8302, 1), (0x8306, 1)];
    let mut b = Vec::new();
    put16(&mut b, props.len() as u16);
    for (id, flags) in props {
        put16(&mut b, id);
        put16(&mut b, flags);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;
    use crate::protocol::{PROTOCOL_ARC, PROTOCOL_ARC_2809, RESULT_ERROR, RESULT_SUCCESS};
    /// Upstream `build_device_name(0x1234)` bytes; reply must echo the id and
    /// carry the NUL-terminated name, with a length field that agrees.
    #[test]
    fn device_name_round_trip_matches_the_upstream_request() {
        let mut s = state(2, 2);
        let r = s.handle(&[0x27, 0xFF, 0x00, 0x0A, 0x12, 0x34, 0x10, 0x02, 0x00, 0x00]).unwrap();
        assert_eq!(&r[..10], &[0x27, 0xFF, 0x00, 0x10, 0x12, 0x34, 0x10, 0x02, 0x00, 0x01]);
        assert_eq!(&r[10..], b"Sim-A\0");
    }

    #[test]
    fn channel_count_sits_at_the_offsets_the_parser_reads() {
        let mut s = state(40, 20);
        let r = s.handle(&req(PROTOCOL_ARC, 7, OP_CHANNEL_COUNT, &[0, 0])).unwrap();
        assert_eq!(rd16(&r, 12), Some(40));
        assert_eq!(rd16(&r, 14), Some(20));
    }

    /// Captured `build_set_device_name("AVIO", 0)` bytes (protocol.rs test).
    #[test]
    fn set_device_name_accepts_the_captured_request_and_validates() {
        let mut s = state(1, 1);
        let captured = [0x28, 0x09, 0x00, 0x0F, 0x00, 0x00, 0x10, 0x01, 0x00, 0x00, 0x41, 0x56, 0x49, 0x4F, 0x00];
        let r = s.handle(&captured).unwrap();
        assert_eq!(rd16(&r, 8), Some(RESULT_SUCCESS));
        assert_eq!(s.name, "AVIO");
        let bad = req(PROTOCOL_ARC_2809, 1, OP_DEVICE_NAME_SET, b"\0\0bad name\0");
        assert_eq!(rd16(&s.handle(&bad).unwrap(), 8), Some(RESULT_ERROR));
        let reset = req(PROTOCOL_ARC, 2, OP_DEVICE_NAME_SET, &[0, 0]);
        s.handle(&reset).unwrap();
        assert_eq!(s.name, "Sim-A");
    }

    /// Upstream `build_set_latency(2.0)` — preamble + 2_000_000 ns twice.
    #[test]
    fn latency_write_uses_the_upstream_record_walk() {
        let mut s = state(1, 1);
        let mut payload = vec![0, 0];
        payload.extend_from_slice(&[
            0x05, 0x04, 0x82, 0x05, 0x00, 0x20, 0x02, 0x11, 0x00, 0x04, 0x83, 0x01, 0x00, 0x24, 0x03, 0x10,
            0x00, 0x04, 0x83, 0x02, 0x83, 0x06,
        ]);
        payload.extend_from_slice(&2_000_000u32.to_be_bytes());
        payload.extend_from_slice(&2_000_000u32.to_be_bytes());
        let r = s.handle(&req(PROTOCOL_ARC, 9, OP_DEVICE_SETTINGS_SET, &payload)).unwrap();
        assert_eq!(rd16(&r, 8), Some(RESULT_SUCCESS));
        assert_eq!(s.latency_ns, 2_000_000);
        let settings = s.handle(&req(PROTOCOL_ARC, 10, OP_DEVICE_SETTINGS, &[0, 0])).unwrap();
        // 0x8205 is the third record; its pointer leads to the value.
        assert_eq!(rd16(&settings, HEADER + 2 + 8), Some(0x8205));
        let ptr = usize::from(rd16(&settings, HEADER + 2 + 10).unwrap());
        assert_eq!(rd32(&settings, ptr), Some(2_000_000));
    }
}
