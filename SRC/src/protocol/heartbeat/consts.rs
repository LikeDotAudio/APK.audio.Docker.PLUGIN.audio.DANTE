// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The heartbeat's wire numbers: protocol id, header size, record types, and
//! the conmon message type of the interface-statistics status.

pub const HEARTBEAT_PROTOCOL: u16 = 0xFFFE;
pub const HEARTBEAT_HEADER_SIZE: usize = 0x20;

pub const RECORD_INTERFACE_TRAFFIC: u16 = 0x8000;
pub const RECORD_CLOCK_OFFSET: u16 = 0x8001;
pub const RECORD_SIGNAL_PRESENCE: u16 = 0x8002;
pub const RECORD_FLOW_LATENCY: u16 = 0x8003;
pub const RECORD_LATE_PACKETS: u16 = 0x8004;

/// Conmon message type of the interface-statistics status.
pub const CONMON_INTERFACE_STATISTICS: u16 = 0x0040;
