// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Device name: the 0x1002 read and the 0x1001 rename / reset.

use super::super::wire::envelope::{HEADER_SIZE, build, expect_family as expect};
use super::super::wire::errors::{malformed, truncated};
use super::super::wire::names::validate_device_name;
use super::super::{PROTOCOL_ARC, PROTOCOL_ARC_2809, ProtocolError, Request};
use super::consts::{COMMON_ARC_PROTOCOL_IDS, OPCODE_DEVICE_NAME, OPCODE_DEVICE_NAME_SET};

pub fn request_device_name(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_NAME, &[])
}

/// The body is exactly the name and one terminating NUL.
pub fn parse_device_name(data: &[u8]) -> Result<String, ProtocolError> {
    let env = expect(data, OPCODE_DEVICE_NAME, &COMMON_ARC_PROTOCOL_IDS)?;
    let (&terminator, name) = env.body.split_last().ok_or(truncated(HEADER_SIZE + 1, data.len()))?;
    if terminator != 0 || name.contains(&0) {
        return Err(malformed("device name is not a single NUL-terminated string"));
    }
    std::str::from_utf8(name).map(str::to_owned).map_err(|_| malformed("device name is not UTF-8"))
}

pub fn encode_device_name_body(name: &str) -> Vec<u8> {
    let mut body = name.as_bytes().to_vec();
    body.retain(|&b| b != 0);
    body.push(0);
    body
}

/// Rename the device. Sent on `0x2809` exactly as the shipping controller
/// does (captured bytes in the tests); validated first.
pub fn request_set_device_name(txn: u16, name: &str) -> Result<Request, ProtocolError> {
    validate_device_name(name)?;
    Ok(build(PROTOCOL_ARC_2809, txn, OPCODE_DEVICE_NAME_SET, &encode_device_name_body(name)))
}

/// Return the device to its factory name (empty rename, legacy family).
pub fn request_reset_device_name(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_NAME_SET, &[])
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::*;
    use crate::protocol::*;

    #[test]
    fn device_rename_matches_golden_bytes_and_validates() {
        assert_eq!(
            request_set_device_name(0, "AVIO").unwrap().bytes,
            [0x28, 0x09, 0x00, 0x0F, 0x00, 0x00, 0x10, 0x01, 0x00, 0x00, 0x41, 0x56, 0x49, 0x4F, 0x00]
        );
        assert_eq!(
            request_set_device_name(0x261B, "avio-bt-11").unwrap().bytes,
            hex("280900152 61b10010000617669 6f2d62742d313100".replace(' ', "").as_str())
        );
        assert_eq!(
            request_set_device_name(0, "Studio-AVIO").unwrap().bytes,
            hex("2809001600001001000053747564696f2d4156494f00")
        );
        assert!(request_set_device_name(0, &"a".repeat(31)).is_ok());
        for bad in ["", "-foo", "foo-", "foo_bar", "foo bar", "über", "foo.bar", "a:b", &"a".repeat(32)] {
            assert!(request_set_device_name(0, bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn device_name_captured() {
        assert_eq!(parse_device_name(&hex(DEVICE_NAME_AVIO_AES3)).as_deref(), Ok("avio-aes3-1"));
        let mut r = vec![0x27, 0xFF, 0x00, 0x16, 0x9e, 0x7f, 0x10, 0x02, 0x00, 0x01];
        r.extend_from_slice(b"avio-aes3-1\x00");
        assert_eq!(parse_device_name(&r).as_deref(), Ok("avio-aes3-1"));
        let unterminated = encode_reply(PROTOCOL_ARC, 0, OPCODE_DEVICE_NAME, RESULT_SUCCESS, b"abc");
        assert!(parse_device_name(&unterminated).is_err());
        let embedded = encode_reply(PROTOCOL_ARC, 0, OPCODE_DEVICE_NAME, RESULT_SUCCESS, b"a\0b\0");
        assert!(parse_device_name(&embedded).is_err());
    }

    #[test]
    fn device_name_encoder_round_trips() {
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_NAME, RESULT_SUCCESS, &encode_device_name_body("Stagebox"));
        assert_eq!(parse_device_name(&r).as_deref(), Ok("Stagebox"));
    }
}
