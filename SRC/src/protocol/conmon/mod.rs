// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Conmon — Dante's "control & monitoring" channel. SANS-IO.
//!
//! Everything a controller does to a device that is NOT routing goes here:
//! identify (flash the LED), sample rate, encoding (bit depth), AES67 mode,
//! preferred PTP leader, clock status, the read-only lock status — and the
//! other half of the conversation, the **publications** a device multicasts
//! on `224.0.0.231:8702` whenever something about it changes.
//!
//! # Packet layout (settings protocol `0xFFFF`, UDP 8700 / 8702)
//!
//! ```text
//!  0      2      4       6      8                16         24      26      28
//! +------+------+-------+------+----------------+----------+-------+-------+------ …
//! |FFFF  |length|msg id |0000  | device id (8)  |"Audinate"|version|msgtype| tail
//! +------+------+-------+------+----------------+----------+-------+-------+------ …
//! ```
//!
//! * `device id` is the sender: a controller writes its own MAC + `0000`; a
//!   device writes its MAC + `0000` or its EUI-64 (`MAC[0..3] FF FE MAC[3..6]`).
//!   [`device_mac_from_id`] undoes both.
//! * `version` is the record/protocol version (`0x0724`, `0x073A`, …). For the
//!   clock record it is the clock record revision, and the device checks it.
//! * `msgtype` is what upstream calls the conmon opcode — `0x0020` clock status,
//!   `0x0080` sample-rate status, `0x0102` "RX channels changed", …
//!
//! # Replies are publications, not answers
//!
//! A device does NOT answer a settings request the way ARC does. It publishes
//! the resulting status record — on the 8702 multicast group, and sometimes also
//! unicast from its port 8700 — and the message id is NOT guaranteed to echo the
//! request's. So a controller should `Transport::send` these requests and pick
//! the result out of [`parse_notification`] for that device, instead of blocking
//! on a transaction-id match. The CMC register ([`request_cmc_register`]) is the
//! one packet on port 8800.
//!
//! # What is not here
//!
//! * DDP lock / unlock on UDP 8002 needs a vendor key and a secretbox exchange —
//!   it is a WRITE, and this crate is read-only there. The lock STATE is read
//!   through conmon ([`request_lock_status`] → message `0x1009`) instead.
//! * upstream `dapi.rs` is the DDM (Dante Domain Manager) TCP framing that
//!   wraps these same settings packets for managed devices. Not a wire this
//!   controller speaks yet; when it does, it wraps the builders below.
//!
//! Reference implementation, public domain (Unlicense): chris-ritsen/
//! network-audio-controller — `netaudio-core/src/commands/{settings,clock}.rs`,
//! `responses/{conmon,conmon_detail,clock}.rs`, and python
//! `netaudio/dante/services/notification*.py`, `const.py`. Captured bytes in the
//! tests (`fixtures.rs`) come from that project's fixtures.
//!
//! | File            | Owns                                                        |
//! |-----------------|-------------------------------------------------------------|
//! | `consts`        | layout offsets, versions, `MSG_*` types, supported values   |
//! | `identity`      | sender field ⇄ MAC, MAC formatting                          |
//! | `header`        | the 28-byte settings header: encode, `Origin`, strict check |
//! | `requests`      | identify / sample rate / encoding / AES67 / lock / CMC      |
//! | `clock_control` | the 0x0021 clock-control write, preferred-leader guard      |
//! | `clock_status`  | the 0x0020 clock record                                     |
//! | `configurable`  | the configurable-u32 record (rate, encoding, pull-up)       |
//! | `aes67`         | the 0x1007 AES67 status record                              |
//! | `lock`          | the 0x1009 lock status record                               |
//! | `routing_ready` | the 0x0100 routing-ready record                             |
//! | `change`        | `Change` / `Invalidation` — what a publication makes stale  |
//! | `notification`  | `Notification`, `parse_notification`, bare publications     |

mod aes67;
mod change;
mod clock_control;
mod clock_status;
mod configurable;
mod consts;
mod header;
mod identity;
mod lock;
mod notification;
mod requests;
mod routing_ready;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod fuzz_tests;

pub use aes67::*;
pub use change::*;
pub use clock_control::*;
pub use clock_status::*;
pub use configurable::*;
pub use consts::*;
pub use header::{Origin, encode_packet};
pub use identity::{device_id_from_mac, device_mac_from_id, format_mac};
pub use lock::*;
pub use notification::*;
pub use requests::*;
pub use routing_ready::*;
