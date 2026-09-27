// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Cross-parser robustness sweeps: every parser rejects truncation and
//! survives garbage.

use super::fixtures::*;
use super::*;
use crate::model::Direction;
use crate::protocol::wire::test_support::*;

#[test]
fn every_parser_rejects_truncation() {
    assert_truncations_fail(&hex(CHANNEL_COUNT_AVIO_AES3), parse_channel_count);
    assert_truncations_fail(&hex(DEVICE_NAME_AVIO_AES3), parse_device_name);
    assert_truncations_fail(&hex(DEVICE_INFO_LX_DANTE), parse_device_info);
    assert_truncations_fail(&hex(DEVICE_INFO_AVIO_AES3), parse_device_info);
    assert_truncations_fail(&hex(SETTINGS_AVIO_AES3), parse_device_settings);
    assert_truncations_fail(&hex(SETTINGS_LX_DANTE), parse_device_settings);
    assert_truncations_fail(&hex(TX_INFO_ISSUE_59_PAGE_2), parse_tx_channels);
    assert_truncations_fail(&hex(TX_NAMES_ISSUE_59), parse_tx_channel_names);
    assert_truncations_fail(&request_set_channel_name(1, Direction::Tx, 3, Some("vox")).unwrap().bytes, |d| decode_request(d).map(|(_, r)| r));
    // With a repaired length, a cut TX page must not parse as the full one.
    let full = hex(TX_INFO_ISSUE_59_PAGE_2);
    for len in HEADER_SIZE + 3..full.len() {
        assert_ne!(parse_tx_channels(&fix_length(full[..len].to_vec())).map(|p| p.items.len()), Ok(32), "len {len}");
    }
}

#[test]
fn every_parser_survives_garbage() {
    assert_garbage_never_panics(&hex(CHANNEL_COUNT_AVIO_AES3), parse_channel_count);
    assert_garbage_never_panics(&hex(DEVICE_NAME_AVIO_AES3), parse_device_name);
    assert_garbage_never_panics(&hex(DEVICE_INFO_LX_DANTE), parse_device_info);
    assert_garbage_never_panics(&hex(SETTINGS_AVIO_AES3), parse_device_settings);
    assert_garbage_never_panics(&hex(TX_INFO_ISSUE_59_PAGE_2), parse_tx_channels);
    assert_garbage_never_panics(&hex(TX_NAMES_ISSUE_59), parse_tx_channel_names);
    assert_garbage_never_panics(&request_set_latency(1, 250).bytes, |d| decode_request(d).map(|(_, r)| r));
}
