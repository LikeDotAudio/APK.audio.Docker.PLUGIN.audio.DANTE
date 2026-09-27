// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The Dante heartbeat — the multicast every Dante device sends to
//! `224.0.0.233:8708` about once a second, WITHOUT being asked. SANS-IO.
//!
//! WHY IT MATTERS. It is free, passive telemetry: listening costs nothing and
//! transmits nothing, so it is the safe way to learn a device's clock drift,
//! per-channel signal presence, link traffic and receive-flow health while
//! real gear is live. The controller also uses it as a liveness signal.
//!
//! # Packet layout
//!
//! ```text
//! 0      2      4      6      8               16          24          32
//! +------+------+------+------+---------------+-----------+-----------+
//! |FFFE  |length| seq  | 0000 | device EUI-64 | "Audinate"| family... |
//! +------+------+------+------+---------------+-----------+-----------+
//! then records, back to back, each:  length:u16 | type:u16 | ...
//!   (length includes the 4-byte record header, multiple of 4)
//! ```
//!
//! | Record | What it carries                                               |
//! |--------|---------------------------------------------------------------|
//! | 0x8000 | interface traffic: per-NIC tx/rx byte rate + error counters   |
//! | 0x8001 | clock frequency offset, signed parts-per-billion              |
//! | 0x8002 | signal presence: one byte per TX then RX channel              |
//! | 0x8003 | receive-flow latency, in samples, + the sample rate           |
//! | 0x8004 | receive-flow late-packet counters (cumulative)                |
//!
//! Unknown record types are skipped; a malformed known record is dropped
//! WHOLE (never a partial value) and the rest of the packet still counts.
//! Only a broken outer envelope or record chain fails the parse.
//!
//! The interface-statistics conmon message (`0xFFFF` family, message type
//! `0x0040`) carries the same traffic numbers plus link speed; its parser
//! lives here too ([`parse_interface_statistics`]) so both sources produce
//! the one [`InterfaceTraffic`] shape.
//!
//! Reference (public domain): chris-ritsen/network-audio-controller —
//! `netaudio-core/src/{heartbeat,heartbeat_clock,heartbeat_connection_health,
//! heartbeat_interface_traffic,signal_presence}.rs`, `responses/conmon.rs`
//! (`parse_interface_statistics_status`), and the Python
//! `dante/{metering,heartbeat_connection_health,interface_statistics}.py`.
//! Every test in this folder uses bytes captured from real devices by that
//! project.
//!
//! | File                   | Owns                                                  |
//! |------------------------|-------------------------------------------------------|
//! | `consts`               | protocol id, header size, record types, conmon 0x0040 |
//! | `values`               | `InterfaceTraffic`, `FlowHealth`, `Heartbeat`         |
//! | `presence`             | `SignalPresence`: what one presence byte means        |
//! | `envelope`             | `Record`, `records`: envelope check + record chain    |
//! | `identity`             | EUI-64 → device id and MAC                            |
//! | `records/`             | the five per-record decoders and their shape checks   |
//! | `health`               | latency + late-packet vectors → `FlowHealth`          |
//! | `parse`                | `parse_heartbeat`: identify, fold records, finish     |
//! | `interface_statistics` | `parse_interface_statistics` (conmon 0x0040)          |
//! | `encode`               | `encode_heartbeat` for the simulator                  |
//! | `fixtures` (test)      | captured packets and record builders                  |
//! | `parse_tests` (test)   | `parse_heartbeat` against captures and hand records   |
//! | `fuzz_tests` (test)    | garbage never panics                                  |

mod consts;
mod encode;
mod envelope;
mod health;
mod identity;
mod interface_statistics;
mod parse;
mod presence;
mod records;
mod values;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod parse_tests;

pub use consts::*;
pub use encode::encode_heartbeat;
pub use envelope::{Record, records};
pub use identity::mac_from_eui64;
pub use interface_statistics::parse_interface_statistics;
pub use parse::parse_heartbeat;
pub use presence::SignalPresence;
pub use values::{FlowHealth, Heartbeat, InterfaceTraffic};

