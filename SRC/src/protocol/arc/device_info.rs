// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Device info (0x1003): the read, its pointer layout, and the simulator's
//! reply body.

use super::super::bytes::{patch_u16, read_cstr_strict, read_u16};
use super::super::wire::envelope::{HEADER_SIZE, build, expect_family as expect};
use super::super::wire::errors::{malformed, truncated};
use super::super::{PROTOCOL_ARC, ProtocolError, Request};
use super::consts::{COMMON_ARC_PROTOCOL_IDS, OPCODE_DEVICE_INFO, legacy_or_2809};

/// What ARC says about the hardware. ARC itself carries the model code and
/// the factory name; manufacturer and versions come from conmon's make/model
/// records and stay `None` here — the controller merges both.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceInfo {
    /// Model code, e.g. `DIOAES3`, `Audinate DCM`.
    pub model_id: Option<String>,
    /// Best model label ARC has — the model code again (conmon's product
    /// name, when read, is better and should win).
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub software_version: Option<String>,
    pub firmware_version: Option<String>,
    /// Factory ("display") name, e.g. `LX-DANTE-081258`.
    pub default_name: Option<String>,
}

const INFO_BODY_MIN: usize = 18;
const INFO_CODE_PTR: usize = 6;
const INFO_PORT_PTR: usize = 8;
const INFO_NAME_PTR: usize = 12;
const INFO_DISPLAY_PTR: usize = 14;
/// Alternate layout seen on AVIO firmware (body word 10 = 0x3100): the
/// current name is at body+20 and the factory name at body+22. The reference
/// reports empty names for it; this is read best-effort, never required.
const INFO_ALT_DISPLAY_PTR: usize = 22;

pub fn request_device_info(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_INFO, &[])
}

pub fn request_device_info_for(protocol_id: u16, txn: u16) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    Ok(build(protocol_id, txn, OPCODE_DEVICE_INFO, &[]))
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

pub fn parse_device_info(data: &[u8]) -> Result<DeviceInfo, ProtocolError> {
    let env = expect(data, OPCODE_DEVICE_INFO, &COMMON_ARC_PROTOCOL_IDS)?;
    let body = env.body;
    if body.len() < INFO_BODY_MIN {
        return Err(truncated(HEADER_SIZE + INFO_BODY_MIN, data.len()));
    }
    let min_ptr = HEADER_SIZE + INFO_BODY_MIN;
    let ptr = |off| read_u16(body, off).map(usize::from).unwrap_or(0);
    let required = |p: usize, what: &str| -> Result<String, ProtocolError> {
        if p < min_ptr {
            return Err(malformed(format!("device info {what} pointer 0x{p:04X} is inside the header")));
        }
        read_cstr_strict(data, p).ok_or_else(|| malformed(format!("device info {what} string is unterminated")))
    };

    let code = required(ptr(INFO_CODE_PTR), "model code")?;
    let _port = required(ptr(INFO_PORT_PTR), "port")?;
    let (name_ptr, display_ptr) = (ptr(INFO_NAME_PTR), ptr(INFO_DISPLAY_PTR));
    let display = if (name_ptr == 0 && display_ptr == 0) || name_ptr < min_ptr {
        // Reference: no names in this layout. Best effort: the AVIO layout.
        let alt = ptr(INFO_ALT_DISPLAY_PTR);
        (alt >= min_ptr).then(|| read_cstr_strict(data, alt)).flatten().unwrap_or_default()
    } else {
        required(name_ptr, "name")?;
        required(display_ptr, "display name")?
    };

    let code = non_empty(code);
    Ok(DeviceInfo {
        model_id: code.clone(),
        model: code,
        manufacturer: None,
        software_version: None,
        firmware_version: None,
        default_name: non_empty(display),
    })
}

/// Simulator: a device-info reply body in the reference's pointer layout.
/// `current_name` fills the name slot (the device's live name).
pub fn encode_device_info_body(info: &DeviceInfo, current_name: &str) -> Vec<u8> {
    let mut body = vec![0u8; INFO_BODY_MIN];
    let code = info.model_id.as_deref().or(info.model.as_deref()).unwrap_or("");
    let display = info.default_name.as_deref().unwrap_or("");
    for (slot, text) in [
        (INFO_CODE_PTR, code),
        (INFO_PORT_PTR, ""),
        (INFO_NAME_PTR, current_name),
        (INFO_DISPLAY_PTR, display),
    ] {
        let at = (HEADER_SIZE + body.len()) as u16;
        patch_u16(&mut body, slot, at);
        body.extend(text.bytes().filter(|&b| b != 0));
        body.push(0);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::*;
    use crate::protocol::*;

    #[test]
    fn device_info_captured() {
        // Reference golden: model_code "Audinate DCM", display "LX-DANTE-081258".
        let lx = parse_device_info(&hex(DEVICE_INFO_LX_DANTE)).unwrap();
        assert_eq!(lx.model_id.as_deref(), Some("Audinate DCM"));
        assert_eq!(lx.model.as_deref(), Some("Audinate DCM"));
        assert_eq!(lx.default_name.as_deref(), Some("LX-DANTE-081258"));
        assert_eq!((lx.manufacturer, lx.software_version, lx.firmware_version), (None, None, None));
        // Reference golden: model_code "DIOAES3", names empty in that layout;
        // the alternate-layout fallback recovers the factory name.
        let avio = parse_device_info(&hex(DEVICE_INFO_AVIO_AES3)).unwrap();
        assert_eq!(avio.model_id.as_deref(), Some("DIOAES3"));
        assert_eq!(avio.default_name.as_deref(), Some("AVIOAES3-53ef37"));
    }

    #[test]
    fn device_info_encoder_round_trips() {
        let info = DeviceInfo {
            model_id: Some("DIOAES3".into()),
            model: Some("DIOAES3".into()),
            default_name: Some("AVIOAES3-53ef37".into()),
            ..DeviceInfo::default()
        };
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_INFO, RESULT_SUCCESS, &encode_device_info_body(&info, "avio"));
        assert_eq!(parse_device_info(&r), Ok(info));
    }
}
