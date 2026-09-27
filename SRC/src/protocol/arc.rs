// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! ARC — Audinate Routing Control, UDP 4440 — the envelope and the
//! device-level reads and writes: channel count, device name, device info,
//! device settings, TX channels, TX channel names, channel renames, latency.
//!
//! # The envelope
//!
//! Every datagram starts with the ten-byte ARC header (protocol, length,
//! transaction, opcode, result). It lives in `protocol::wire::envelope`,
//! shared with the subscription and flows codecs, and is re-exported here as
//! [`Envelope`], [`envelope`], [`check`], [`build`] and [`encode_reply`].
//!
//! # Legacy and modern protocol ids
//!
//! The first word selects a protocol family. Legacy devices speak `0x27FF`
//! (plus `0x2729` for the "flow" commands and `0x2801` on some settings
//! replies); newer firmware also speaks the modern `0x2809` / `0x280F`
//! families. The reference implementation accepts, per reply kind, exactly
//! the ids it has seen on the wire — this module keeps those same lists
//! ([`COMMON_ARC_PROTOCOL_IDS`], [`DEVICE_SETTINGS_ARC_PROTOCOL_IDS`]) rather
//! than accepting "anything that looks like ARC", because a reply under the
//! wrong family is a different structure, not the same one with a new label.
//! Requests default to what the reference sends by default (`0x27FF`, except
//! device rename on `0x2809` and legacy channel rename on `0x2729`, both
//! verified against controller captures); `*_for` variants select a family.
//!
//! # Pointers
//!
//! Replies are a record table followed by a string heap, pointers counted
//! from the start of the datagram; every parser bounds-checks them (see
//! `tx_channels`). Anything else is `ProtocolError`, never a panic.
//!
//! # Paging
//!
//! TX channels come 32 to a page (`request_tx_channels(txn, page)` asks for
//! channels `page*32+1 ..`). A device says `RESULT_MORE_PAGES` (0x8112) when
//! another page follows — but captured firmware also answers a full page with
//! plain success when more channels exist, so [`parse_tx_channels`] sets
//! `Page::more` when EITHER the device says so OR the page came back full.
//! The controller bounds the walk with the channel count from
//! [`parse_channel_count`]; an extra read past the end costs one empty page.
//!
//! Reference implementation (public domain / Unlicense), ported and credited:
//! chris-ritsen/network-audio-controller — `packages/netaudio-core/src/`
//! `protocol.rs`, `parser.rs`, `commands/{mod,device,settings,flows}.rs`,
//! `responses/{mod,device}.rs`; the captured-byte fixtures (`fixtures.rs`)
//! come from that project's `tests/fixtures/` and `responses/tests/`.
//!
//! | File            | Owns                                                   |
//! |-----------------|--------------------------------------------------------|
//! | `consts`        | opcodes, record sizes, protocol-id families            |
//! | `channel_count` | 0x1000 channel count                                   |
//! | `device_name`   | 0x1002 read, 0x1001 rename / reset                     |
//! | `device_info`   | 0x1003 device info and its pointer layout              |
//! | `settings`      | 0x1100 settings read, 0x1101 latency write             |
//! | `tx_channels`   | 0x2000 TX channel pages (both layouts)                 |
//! | `tx_names`      | 0x2010 TX friendly-name pages                          |
//! | `rename`        | 0x2013 / 0x3001 / 0x3401 channel renames               |
//! | `decode`        | `ArcRequest` — requests decoded back (simulator side)  |

mod channel_count;
mod consts;
mod decode;
mod device_info;
mod device_name;
mod rename;
mod settings;
mod tx_channels;
mod tx_names;
#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod fuzz_tests;

pub use super::wire::envelope::{Envelope, HEADER_SIZE, build, check, encode_reply, envelope, is_arc_protocol};
pub use super::wire::names::{NAME_MAX_LENGTH, validate_channel_name, validate_device_name};
pub use channel_count::*;
pub use consts::*;
pub use decode::*;
pub use device_info::*;
pub use device_name::*;
pub use rename::*;
pub use settings::*;
pub use tx_channels::*;
pub use tx_names::*;
