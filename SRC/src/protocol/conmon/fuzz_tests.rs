// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Cross-parser robustness: hostile input never panics, and every captured
//! publication parses as some notification.

use super::fixtures::*;
use super::*;

#[test]
fn hostile_input_never_panics() {
    let parsers: [fn(&[u8]) -> bool; 9] = [
        |d| parse_notification(d).is_ok(),
        |d| parse_clock_detail(d).is_ok(),
        |d| parse_clock_status(d).is_ok(),
        |d| parse_sample_rate_status(d).is_ok(),
        |d| parse_sample_rate_pullup_status(d).is_ok(),
        |d| parse_aes67_status(d).is_ok(),
        |d| parse_lock_status(d).is_ok(),
        |d| parse_routing_ready(d).is_ok(),
        |d| parse_encoding_status(d).is_ok(),
    ];
    let mut inputs: Vec<Vec<u8>> = vec![vec![], vec![0xFF; 3], vec![0xFF; 28], vec![0; 4096]];
    for cap in all_captures() {
        for n in 0..=cap.len() {
            inputs.push(cap[..n].to_vec());
        }
        // every single-byte corruption, with the length field kept honest
        for i in 0..cap.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut m = cap.clone();
                m[i] = v;
                inputs.push(m);
            }
        }
    }
    // xorshift noise, some of it wearing a valid header
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for round in 0..4000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x % 300) as usize;
        let mut v: Vec<u8> = (0..len).map(|i| (x >> (i % 56)) as u8 ^ i as u8).collect();
        if round % 2 == 0 && len >= HEADER_LEN {
            v[0..2].copy_from_slice(&[0xFF, 0xFF]);
            v[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            v[16..24].copy_from_slice(MAGIC);
            let t = [MSG_CLOCK_STATUS, MSG_SAMPLE_RATE_STATUS, MSG_LOCK_STATUS, MSG_AES67_STATUS, MSG_ROUTING_READY][round % 5];
            v[26..28].copy_from_slice(&t.to_be_bytes());
        }
        inputs.push(v);
    }
    for input in &inputs {
        for p in parsers {
            let _ = p(input);
        }
    }
}

#[test]
fn every_capture_parses_as_some_notification() {
    for cap in all_captures() {
        let n = parse_notification(&cap).unwrap();
        assert!(!matches!(n, Notification::Malformed { .. }), "{n:?}");
    }
}
