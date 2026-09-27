// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Per-record decoders. Each returns `None` to drop its record WHOLE —
//! never a partial value — and the rest of the heartbeat still counts.
//!
//! | File       | Owns                                                  |
//! |------------|-------------------------------------------------------|
//! | `geometry` | the shared shape checks: standard header, flow vector |
//! | `clock`    | 0x8001 clock frequency offset                         |
//! | `traffic`  | 0x8000 per-interface traffic                          |
//! | `signal`   | 0x8002 signal-presence bytes                          |
//! | `flows`    | 0x8003 latency vector, 0x8004 late-packet vector      |

mod clock;
mod flows;
mod geometry;
mod signal;
mod traffic;

pub(super) use clock::clock_offset;
pub(super) use flows::{flow_latency, late_packets};
pub(super) use signal::signal_presence;
pub(super) use traffic::interface_traffic;
