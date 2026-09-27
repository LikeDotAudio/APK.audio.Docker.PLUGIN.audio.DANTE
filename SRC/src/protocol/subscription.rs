// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Receive channels, their subscriptions, and changing them — SANS-IO.
//!
//! Owns: reading what every RX channel of a device listens to (and how that
//! is going), and building the packets that route or un-route one. Two
//! generations of the wire are spoken, because Dante devices in the field
//! speak both:
//!
//! | Operation            | Legacy ARC (0x27FF)        | Modern ARC (0x2809 / 0x280F)        |
//! |----------------------|----------------------------|-------------------------------------|
//! | read RX channels     | `0x3000`, 16 per page      | `0x3400` receiver channel status    |
//! | subscribe            | `0x3010`                   | `0x3410` subscription page (set)    |
//! | unsubscribe          | `0x3014`                   | `0x3410` subscription page (clear)  |
//!
//! The contract API (`request_rx_channels`, `request_subscribe`,
//! `request_unsubscribe`) is the LEGACY form — every ARC device answers it.
//! The `*_2809` builders/parsers are the modern form, for devices whose mDNS
//! `arcp_vers` says 2.8.9 / 2.8.15; the controller picks.
//!
//! WHY TWO STATUS CODES. A receiver reports a subscription status code AND a
//! receiver-health code for every channel. Code 1 means DYNAMIC when health is
//! 0x0101 and UNRESOLVED when health is 0 — observed on real devices, so the
//! translator (`SubscriptionStatus::from_codes`) takes both, and the one-code
//! `from_code` refuses to guess about 1.
//!
//! Every parser here is total: hostile bytes give `Err`, never a panic, never
//! an out-of-bounds read (see the truncation/mutation tests at the bottom).
//!
//! Reference (public domain, ported with thanks): chris-ritsen/
//! network-audio-controller — `netaudio-core/src/{parser.rs (parse_rx_page),
//! commands/subscriptions.rs, responses/channel_status.rs,
//! subscription_status.rs}` and `netaudio/dante/subscription_status.py`.
//! Test vectors are that project's captured device bytes.
//!
//! | File          | Owns                                                        |
//! |---------------|-------------------------------------------------------------|
//! | `consts`      | opcodes, page size, record size, receiver-health word       |
//! | `status`      | Audinate's status table, `SubscriptionStatus` ⇄ wire codes  |
//! | `entry`       | `RxEntry`, the `.` shorthand, entries → `Subscription` rows |
//! | `rx_legacy`   | the 0x3000 legacy RX channel page: request and parse        |
//! | `rx_modern`   | the 0x3400 modern receiver channel status: request, parse   |
//! | `routing`     | subscribe / unsubscribe, legacy and modern; the ack check   |
//! | `device_side` | the simulator's half: decode requests, encode acks + pages  |

mod consts;
mod device_side;
mod entry;
mod routing;
mod rx_legacy;
mod rx_modern;
mod status;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod fuzz_tests;

pub use consts::*;
pub use device_side::*;
pub use entry::{RxEntry, subscriptions_of};
pub use routing::*;
pub use rx_legacy::{parse_rx_channels, request_rx_channels};
pub use rx_modern::{parse_rx_channel_status_2809, request_rx_channel_status_2809};
pub use status::{status_detail, status_identifier};
