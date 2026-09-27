// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The Dante wire protocols — SANS-IO. Bytes in, values out; values in, bytes
//! out. No module under here opens a socket, reads a clock or sleeps, so every
//! one of them is tested with byte arrays and nothing else.
//!
//! | Module          | Wire                                                     |
//! |-----------------|----------------------------------------------------------|
//! | `bytes`         | big-endian readers/writers, bounded string reads         |
//! | `arc`           | ARC envelope; channel count, device name/info/settings,  |
//! |                 | TX channels + names, channel renames (UDP 4440)          |
//! | `subscription`  | RX channels + subscription status, subscribe/unsubscribe |
//! | `flows`         | TX/RX flows (legacy + modern 0x2809/0x280F), multicast   |
//! | `conmon`        | CMC / conmon control (8800) + settings (8700) + the      |
//! |                 | notification multicast 224.0.0.231:8702                  |
//! | `heartbeat`     | heartbeat multicast 224.0.0.233:8708 — clock, traffic    |
//! | `metering`      | metering levels (8751 / 8752)                            |
//!
//! Every request builder returns a [`Request`]; every parser returns
//! `Result<_, ProtocolError>` and NEVER panics on hostile input (fuzz-shaped
//! tests in each module prove it). Reference implementation, public domain:
//! chris-ritsen/network-audio-controller `packages/netaudio-core/src` and
//! `packages/netaudio/src/netaudio/dante/`.

pub mod arc;
pub mod bytes;
pub mod conmon;
pub mod flows;
pub mod heartbeat;
pub mod metering;
pub mod subscription;
pub(crate) mod wire;

use std::sync::atomic::{AtomicU16, Ordering};

// ── Ports ──────────────────────────────────────────────────────────────────
pub const DEVICE_ARC_PORT: u16 = 4440;
pub const DEVICE_ARC_SECONDARY_PORT: u16 = 4455;
pub const DEVICE_LOCK_PORT: u16 = 8002;
pub const DEVICE_SETTINGS_PORT: u16 = 8700;
pub const DEVICE_INFO_PORT: u16 = 8702;
pub const DEVICE_HEARTBEAT_PORT: u16 = 8708;
pub const DEVICE_CONTROL_PORT: u16 = 8800;
pub const CONTROLLER_METERING_PORT: u16 = 8751;
pub const MULTICAST_METERING_PORT: u16 = 8752;
pub const MULTICAST_GROUP_HEARTBEAT: [u8; 4] = [224, 0, 0, 233];
pub const MULTICAST_GROUP_CONTROL_MONITORING: [u8; 4] = [224, 0, 0, 231];

// ── Protocol ids (first u16 of every ARC/CMC packet) ───────────────────────
pub const PROTOCOL_ARC: u16 = 0x27FF;
pub const PROTOCOL_ARC_2729: u16 = 0x2729;
pub const PROTOCOL_ARC_2801: u16 = 0x2801;
pub const PROTOCOL_ARC_2809: u16 = 0x2809;
pub const PROTOCOL_ARC_280F: u16 = 0x280F;
pub const PROTOCOL_CMC: u16 = 0x1200;
pub const PROTOCOL_DDP_LOCK: u16 = 0x0008;
pub const PROTOCOL_SETTINGS: u16 = 0xFFFF;

// ── Result codes ───────────────────────────────────────────────────────────
pub const RESULT_REQUEST: u16 = 0x0000;
pub const RESULT_SUCCESS: u16 = 0x0001;
pub const RESULT_ERROR: u16 = 0x0022;
pub const RESULT_FRONTEND_UNAVAILABLE: u16 = 0x0030;
pub const RESULT_LOCK_REJECTION: u16 = 0x0600;
pub const RESULT_MORE_PAGES: u16 = 0x8112;

/// Human words for a result code — used in every `CommandOutcome.detail`.
pub fn result_label(code: u16) -> &'static str {
    match code {
        RESULT_REQUEST => "request",
        RESULT_SUCCESS => "success",
        RESULT_ERROR => "error",
        RESULT_FRONTEND_UNAVAILABLE => "front end unavailable",
        RESULT_LOCK_REJECTION => "device is locked",
        RESULT_MORE_PAGES => "success (more pages)",
        _ => "unknown result",
    }
}

/// One datagram to send, and which device port it belongs on. The port is a
/// DEFAULT — the controller replaces the ARC port with the one mDNS
/// advertised when it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub port: u16,
    pub protocol_id: u16,
    pub opcode: u16,
    pub transaction_id: u16,
    pub bytes: Vec<u8>,
}

/// A page of a paginated read. `more` is true when the device answered
/// `RESULT_MORE_PAGES` and another page must be asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Fewer bytes than the structure needs.
    Truncated { needed: usize, got: usize },
    /// The length field disagrees with the datagram.
    BadLength,
    /// Not the protocol/opcode this parser reads.
    Unexpected { protocol_id: u16, opcode: u16 },
    /// The device answered, and said no.
    Rejected { code: u16 },
    /// Structurally wrong in a way worth a sentence.
    Malformed(String),
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolError::Truncated { needed, got } => write!(f, "truncated: needed {needed} bytes, got {got}"),
            ProtocolError::BadLength => write!(f, "length field disagrees with datagram"),
            ProtocolError::Unexpected { protocol_id, opcode } => {
                write!(f, "unexpected packet protocol 0x{protocol_id:04X} opcode 0x{opcode:04X}")
            }
            ProtocolError::Rejected { code } => write!(f, "device said {} (0x{code:04X})", result_label(*code)),
            ProtocolError::Malformed(why) => write!(f, "malformed: {why}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Transaction ids — one counter per controller, wrapping, never 0.
#[derive(Debug, Default)]
pub struct TransactionIds(AtomicU16);

impl TransactionIds {
    pub fn new() -> Self {
        Self(AtomicU16::new(1))
    }
    pub fn next(&self) -> u16 {
        loop {
            let id = self.0.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}
