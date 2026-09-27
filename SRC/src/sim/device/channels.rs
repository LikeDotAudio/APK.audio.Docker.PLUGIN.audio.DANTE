// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! TX/RX channel pages (0x2000, 0x2010, 0x3000) and channel rename.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;

impl DeviceState {
    /// The 16-byte audio-format block every channel record points at:
    /// rate, 0x0101, encoding, 0x0400, encoding, encoding, capability bits.
    pub(super) fn channel_metadata(&self) -> Vec<u8> {
        let caps = self.supported_encodings.iter().fold(0u16, |acc, e| {
            acc | match e {
                16 => 0x0002,
                24 => 0x0004,
                32 => 0x0008,
                _ => 0,
            }
        });
        let enc = u16::from(self.encoding);
        let mut b = Vec::with_capacity(16);
        put32(&mut b, self.sample_rate);
        for v in [0x0101, enc, 0x0400, enc, enc, caps] {
            put16(&mut b, v);
        }
        b
    }

    /// 0x2000 page: [n, n], n × (channel, flags, metadata ptr, name ptr),
    /// metadata, names. Reports FACTORY names — labels come from 0x2010.
    pub(super) fn tx_info_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (from, to, more) = window(start, self.tx.len(), TX_PER_PAGE);
        let n = to - from;
        if n == 0 {
            return (vec![0, 0], false);
        }
        let meta = self.channel_metadata();
        let meta_ptr = HEADER + 2 + n * 8;
        let mut strings = Vec::new();
        let mut b = vec![n as u8, n as u8];
        let strings_at = meta_ptr + meta.len();
        for i in from..to {
            put16(&mut b, (i + 1) as u16);
            put16(&mut b, 0x0007);
            put16(&mut b, meta_ptr as u16);
            put16(&mut b, (strings_at + strings.len()) as u16);
            strings.extend(z(&self.tx[i].default_name));
        }
        b.extend(meta);
        b.extend(strings);
        (b, more)
    }

    /// 0x2010 page: [n, n], n × (index, channel, name ptr), pad to 4, names.
    /// Reports the CURRENT name (label, else factory) for every channel.
    pub(super) fn tx_names_page(&self, start: u16, end: u16) -> (Vec<u8>, bool) {
        let limit = if end == 0 { self.tx.len() } else { usize::from(end).min(self.tx.len()) };
        let (from, to, _) = window(start, limit, TX_PER_PAGE);
        let more = to < self.tx.len() && to - from == TX_PER_PAGE;
        let n = to - from;
        if n == 0 {
            return (vec![0, 0], false);
        }
        let mut strings_at = HEADER + 2 + n * 6;
        let pad = (4 - strings_at % 4) % 4;
        strings_at += pad;
        let mut strings = Vec::new();
        let mut b = vec![n as u8, n as u8];
        for i in from..to {
            put16(&mut b, (i + 1) as u16);
            put16(&mut b, (i + 1) as u16);
            put16(&mut b, (strings_at + strings.len()) as u16);
            strings.extend(z(self.tx[i].name()));
        }
        b.extend(std::iter::repeat_n(0u8, pad));
        b.extend(strings);
        (b, more)
    }

    /// 0x3000 page: [n, n], n × 20-byte record (channel, flags, metadata ptr,
    /// tx channel ptr, tx device ptr, rx name ptr, rx status, subscription
    /// status, 4 reserved), metadata, strings.
    pub(super) fn rx_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (from, to, more) = window(start, self.rx.len(), RX_PER_PAGE);
        let n = to - from;
        if n == 0 {
            return (vec![0, 0], false);
        }
        let meta = self.channel_metadata();
        let meta_ptr = HEADER + 2 + n * 20;
        let strings_at = meta_ptr + meta.len();
        let mut strings: Vec<u8> = Vec::new();
        let mut b = vec![n as u8, n as u8];
        for i in from..to {
            let number = (i + 1) as u16;
            let name_ptr = strings_at + strings.len();
            strings.extend(z(self.rx[i].name()));
            let (ch_ptr, dev_ptr, rx_status, sub_status) = match self.subscriptions.get(&number) {
                Some((ch, dev)) => {
                    let ch_ptr = strings_at + strings.len();
                    strings.extend(z(ch));
                    let dev_ptr = strings_at + strings.len();
                    strings.extend(z(dev));
                    (ch_ptr, dev_ptr, 0x0000u16, self.status_for(dev))
                }
                None => (0, 0, 0, 0),
            };
            put16(&mut b, number);
            put16(&mut b, 0x0006);
            put16(&mut b, meta_ptr as u16);
            put16(&mut b, ch_ptr as u16);
            put16(&mut b, dev_ptr as u16);
            put16(&mut b, name_ptr as u16);
            put16(&mut b, rx_status);
            put16(&mut b, sub_status);
            put32(&mut b, 0);
        }
        b.extend(meta);
        b.extend(strings);
        (b, more)
    }

    /// Subscription status the sim reports: 0x0004 SUBSCRIBE_SELF for a route
    /// to itself, else 0x0009 DYNAMIC (connected unicast) — a loopback sim has
    /// no way to fail flow setup, so it does not pretend to.
    fn status_for(&self, tx_device: &str) -> u16 {
        if tx_device == "." || tx_device == self.name {
            0x0004
        } else {
            0x0009
        }
    }

    /// 0x2013 / 0x3001 channel rename. RX layout: channel u16 @12, name
    /// pointer @14; TX: channel u32 @12 (low half @14), pointer @16. A pointer
    /// at or past the end of the packet (no name) resets to factory.
    pub(super) fn apply_channel_name(&mut self, opcode: u16, data: &[u8]) -> bool {
        let (channel, ptr) = if opcode == OP_RX_CHANNEL_NAME_SET {
            (rd16(data, 12), rd16(data, 14))
        } else {
            (rd16(data, 14), rd16(data, 16))
        };
        let (Some(channel), Some(ptr)) = (channel, ptr) else { return false };
        let list = if opcode == OP_RX_CHANNEL_NAME_SET { &mut self.rx } else { &mut self.tx };
        let Some(slot) = usize::from(channel).checked_sub(1).and_then(|i| list.get_mut(i)) else {
            return false;
        };
        match cstr(data, usize::from(ptr)).filter(|s| !s.is_empty()) {
            Some(name) if name.len() <= NAME_MAX => slot.label = Some(name),
            Some(_) => return false,
            None => slot.label = None,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;
    use crate::protocol::{PROTOCOL_ARC, PROTOCOL_ARC_2729, RESULT_MORE_PAGES, RESULT_SUCCESS};
    #[test]
    fn rx_pages_are_sixteen_and_say_more_only_when_full() {
        let mut s = state(2, 20);
        let r1 = s.handle(&req(PROTOCOL_ARC, 1, OP_RX_CHANNELS, &page(1))).unwrap();
        assert_eq!(rd16(&r1, 8), Some(RESULT_MORE_PAGES));
        assert_eq!(&r1[10..12], &[16, 16]);
        let r2 = s.handle(&req(PROTOCOL_ARC, 2, OP_RX_CHANNELS, &page(17))).unwrap();
        assert_eq!(rd16(&r2, 8), Some(RESULT_SUCCESS));
        assert_eq!(&r2[10..12], &[4, 4]);
        assert_eq!(rd16(&r2, 12), Some(17), "first record is channel 17");
    }

    #[test]
    fn tx_info_reports_factory_names_and_tx_names_report_labels() {
        let mut s = state(3, 1);
        // Upstream channel_name_payload(Tx, 2, Some("Kick")).
        let mut payload = vec![0, 0, 2, 1, 0, 0, 0, 2, 0x00, 0x18, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(b"Kick\0");
        s.handle(&req(PROTOCOL_ARC_2729, 6, OP_TX_CHANNEL_NAME_SET, &payload)).unwrap();
        assert_eq!(s.tx[1].name(), "Kick");

        let info = s.handle(&req(PROTOCOL_ARC, 7, OP_TX_CHANNELS, &page(1))).unwrap();
        let second = HEADER + 2 + 8;
        assert_eq!(cstr(&info, usize::from(rd16(&info, second + 6).unwrap())).as_deref(), Some("02"));
        let names = s.handle(&req(PROTOCOL_ARC, 8, OP_TX_CHANNEL_NAMES, &[0, 0, 0, 1, 0, 1, 0, 3])).unwrap();
        let second = HEADER + 2 + 6;
        assert_eq!(rd16(&names, second + 2), Some(2));
        assert_eq!(cstr(&names, usize::from(rd16(&names, second + 4).unwrap())).as_deref(), Some("Kick"));
        // strings are 4-aligned, as upstream pads them
        assert_eq!(usize::from(rd16(&names, HEADER + 2 + 4).unwrap()) % 4, 0);
    }

    #[test]
    fn tx_info_pages_at_thirty_two() {
        let mut s = state(40, 1);
        let r = s.handle(&req(PROTOCOL_ARC, 1, OP_TX_CHANNELS, &page(1))).unwrap();
        assert_eq!(rd16(&r, 8), Some(RESULT_MORE_PAGES));
        assert_eq!(r[10], 32);
        let r = s.handle(&req(PROTOCOL_ARC, 2, OP_TX_CHANNELS, &page(33))).unwrap();
        assert_eq!((rd16(&r, 8), r[10]), (Some(RESULT_SUCCESS), 8));
    }
}
