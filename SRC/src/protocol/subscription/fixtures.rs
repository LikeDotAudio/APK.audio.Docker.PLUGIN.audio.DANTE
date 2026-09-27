// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Captured bytes shared by more than one subscription test file.

use crate::protocol::wire::test_support::hex;

// Captured: avio-bt-1 legacy RX page (one channel, subscribed but the
// transmitter is absent -> status 1 with receiver health 0 = UNRESOLVED).
pub(super) const AVIO_BT_RX: &str = "27ff0055ac4330000001010100010006003800200031004800000001000000007368656c666f72642d6368616e6e656c00613332003a6c650000bb800101001804000018001800046d69632d6d6978004c65667400";

pub(super) fn avio_bt_rx() -> Vec<u8> {
    hex(AVIO_BT_RX)
}
