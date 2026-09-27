// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Request builders other than clock control: identify, sample rate,
//! encoding, AES67, lock status, and the CMC register.

use super::super::{DEVICE_CONTROL_PORT, PROTOCOL_CMC, ProtocolError, Request};
use super::consts::{
    AUDIO_CONFIG_PSEUDO_MAC, MSG_AES67_CONTROL, MSG_CMC_REGISTER, MSG_ENCODING_CONTROL, MSG_IDENTIFY, MSG_LOCK_QUERY,
    MSG_SAMPLE_RATE_CONTROL, SUPPORTED_ENCODINGS, SUPPORTED_SAMPLE_RATES, VERSION_AES67_WRITE, VERSION_AUDIO_CONFIG,
    VERSION_IDENTITY, VERSION_SYSTEM,
};
use super::header::{nonzero_txn, settings_request};
#[cfg(doc)]
use super::{Notification, parse_lock_status};

/// Flash the identify LED. Captured: the shipping controller sends it with an
/// all-zero sender, so `host_mac` is accepted for API symmetry but not written.
pub fn request_identify(txn: u16, _host_mac: [u8; 6]) -> Request {
    settings_request(txn, [0; 6], VERSION_IDENTITY, MSG_IDENTIFY, &100u32.to_be_bytes())
}

fn audio_config_write(txn: u16, message_type: u16, value: u32) -> Request {
    let mut tail = Vec::with_capacity(12);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&1u32.to_be_bytes()); // operation: set
    tail.extend_from_slice(&value.to_be_bytes());
    settings_request(txn, AUDIO_CONFIG_PSEUDO_MAC, VERSION_AUDIO_CONFIG, message_type, &tail)
}

/// Change the sample rate. Only rates in [`SUPPORTED_SAMPLE_RATES`]. The write
/// carries the `RT` pseudo-MAC (captured), not `host_mac`. Result: a
/// [`Notification::SampleRate`] publication.
pub fn request_set_sample_rate(txn: u16, _host_mac: [u8; 6], rate: u32) -> Result<Request, ProtocolError> {
    nonzero_txn(txn)?;
    if !SUPPORTED_SAMPLE_RATES.contains(&rate) {
        return Err(ProtocolError::Malformed(format!("unsupported sample rate {rate} Hz")));
    }
    Ok(audio_config_write(txn, MSG_SAMPLE_RATE_CONTROL, rate))
}

/// Change the PCM bit depth (16 / 24 / 32). Result: a [`Notification::Encoding`].
pub fn request_set_encoding(txn: u16, _host_mac: [u8; 6], bits: u8) -> Result<Request, ProtocolError> {
    nonzero_txn(txn)?;
    if !SUPPORTED_ENCODINGS.contains(&bits) {
        return Err(ProtocolError::Malformed(format!("unsupported encoding {bits} bits")));
    }
    Ok(audio_config_write(txn, MSG_ENCODING_CONTROL, u32::from(bits)))
}

fn probe(txn: u16, host_mac: [u8; 6], message_type: u16) -> Request {
    let mut tail = Vec::with_capacity(12);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&[0; 8]);
    settings_request(txn, host_mac, VERSION_SYSTEM, message_type, &tail)
}

/// Ask for the sample-rate status (current, requested, supported list).
pub fn request_probe_sample_rate(txn: u16, host_mac: [u8; 6]) -> Request {
    probe(txn, host_mac, MSG_SAMPLE_RATE_CONTROL)
}

/// Ask for the encoding status.
pub fn request_probe_encoding(txn: u16, host_mac: [u8; 6]) -> Request {
    probe(txn, host_mac, MSG_ENCODING_CONTROL)
}

/// Turn AES67 mode on or off. Takes effect after a reboot on most devices; the
/// [`Notification::Aes67`] publication says `configured` vs `current`.
pub fn request_set_aes67(txn: u16, host_mac: [u8; 6], enabled: bool) -> Request {
    let mut tail = Vec::with_capacity(8);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&1u16.to_be_bytes());
    tail.extend_from_slice(&u16::from(enabled).to_be_bytes());
    settings_request(txn, host_mac, VERSION_AES67_WRITE, MSG_AES67_CONTROL, &tail)
}

/// Ask for the AES67 status.
pub fn request_probe_aes67(txn: u16, host_mac: [u8; 6]) -> Request {
    let mut tail = Vec::with_capacity(8);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&[0; 4]);
    settings_request(txn, host_mac, VERSION_SYSTEM, MSG_AES67_CONTROL, &tail)
}

/// Read-only lock state (answer: [`Notification::Lock`] / [`parse_lock_status`]).
/// Deviation from the team contract: takes `host_mac` like every other
/// settings request — the device wants a sender.
pub fn request_lock_status(txn: u16, host_mac: [u8; 6]) -> Request {
    settings_request(txn, host_mac, VERSION_SYSTEM, MSG_LOCK_QUERY, &100u32.to_be_bytes())
}

/// CMC register — tells the device a controller at `host_mac` is listening.
/// Protocol `0x1200`, port 8800.
pub fn request_cmc_register(txn: u16, host_mac: [u8; 6]) -> Request {
    let mut p = Vec::with_capacity(20);
    p.extend_from_slice(&PROTOCOL_CMC.to_be_bytes());
    p.extend_from_slice(&20u16.to_be_bytes());
    p.extend_from_slice(&txn.to_be_bytes());
    p.extend_from_slice(&MSG_CMC_REGISTER.to_be_bytes());
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(&host_mac);
    p.extend_from_slice(&[0; 2]);
    Request { port: DEVICE_CONTROL_PORT, protocol_id: PROTOCOL_CMC, opcode: MSG_CMC_REGISTER, transaction_id: txn, bytes: p }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn identify_matches_capture() {
        let r = request_identify(0x0BC9, HOST);
        assert_eq!(r.bytes, hex("ffff00200bc900000000000000000000417564696e6174650731006300000064"));
        assert_eq!((r.port, r.protocol_id, r.opcode, r.transaction_id), (8700, 0xFFFF, 0x0063, 0x0BC9));
    }

    #[test]
    fn sample_rate_and_encoding_writes_are_validated() {
        let r = request_set_sample_rate(0x18B1, HOST, 48_000).unwrap();
        assert_eq!(&r.bytes[4..6], &0x18B1u16.to_be_bytes());
        assert_eq!(&r.bytes[8..14], b"RT\0\0\0\0");
        assert_eq!(&r.bytes[24..28], &[0x07, 0x27, 0x00, 0x81]);
        assert_eq!(&r.bytes[28..40], &hex("000000640000000100 00bb80".replace(' ', "").as_str())[..]);
        for rate in SUPPORTED_SAMPLE_RATES {
            assert_eq!(&request_set_sample_rate(1, HOST, rate).unwrap().bytes[36..40], &rate.to_be_bytes());
        }
        for bad in [0, 1, 12_345, 47_999, u32::MAX] {
            assert!(request_set_sample_rate(1, HOST, bad).is_err(), "{bad}");
        }
        assert!(request_set_sample_rate(0, HOST, 48_000).is_err());
        let e = request_set_encoding(2, HOST, 24).unwrap();
        assert_eq!(&e.bytes[26..28], &[0x00, 0x83]);
        assert_eq!(&e.bytes[36..40], &24u32.to_be_bytes());
        for bad in [0, 8, 20, 64, 255] {
            assert!(request_set_encoding(2, HOST, bad).is_err(), "{bad}");
        }
        assert!(request_set_encoding(0, HOST, 24).is_err());
    }

    #[test]
    fn probes_match_captures() {
        let mac = [0x3E, 0x42, 0x27, 0x4C, 0xFF, 0x24];
        assert_eq!(
            request_probe_sample_rate(0x0042, mac).bytes,
            hex("ffff002800420000 3e42274cff240000 417564696e617465 073a0081 00000064 0000000000000000".replace(' ', "").as_str())
        );
        assert_eq!(
            request_probe_encoding(0x985A, mac).bytes,
            hex("ffff0028985a0000 3e42274cff240000 417564696e617465 073a0083 00000064 0000000000000000".replace(' ', "").as_str())
        );
        assert_eq!(
            request_lock_status(0x18C1, mac).bytes,
            hex("ffff002018c100003e42274cff240000417564696e617465073a100800000064")
        );
    }

    #[test]
    fn aes67_write_and_probe_layout() {
        let on = request_set_aes67(5, HOST, true);
        assert_eq!(&on.bytes[8..14], &HOST);
        assert_eq!(&on.bytes[24..], &hex("07341006000000640001 0001".replace(' ', "").as_str())[..]);
        let off = request_set_aes67(5, HOST, false);
        assert_eq!(&off.bytes[34..36], &[0, 0]);
        assert_eq!(&request_probe_aes67(5, HOST).bytes[24..], &hex("073a10060000006400000000")[..]);
    }

    #[test]
    fn cmc_register_layout() {
        let r = request_cmc_register(0x1234, [0x00, 0x1D, 0xC1, 0x50, 0x23, 0x68]);
        assert_eq!(r.bytes, hex("1200001412341001000000000 01dc15023680000".replace(' ', "").as_str()));
        assert_eq!((r.port, r.protocol_id), (8800, 0x1200));
    }
}
