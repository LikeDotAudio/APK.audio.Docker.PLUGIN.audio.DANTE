// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The simulator — a Dante device that lives on loopback, so the controller
//! can be exercised end to end without a single packet reaching real gear.
//!
//! Owns: [`DeviceState`] (a SANS-IO Dante device: request bytes in, reply
//! bytes out, state mutated in between), [`VirtualDevice`] (that state behind
//! three UDP sockets on a private loopback address, standing in for ARC 4440,
//! CMC/conmon 8800 and settings 8700) and [`PortMapTransport`] (a transport
//! wrapper that sends "port 8800 on 127.0.0.12" to wherever that sim really
//! bound it).
//!
//! WHY A SIM AND NOT ONLY MOCKS. `MockTransport` proves the controller sends
//! the right bytes; it cannot prove that what it sends and what it parses
//! agree with a device that REMEMBERS — subscribe, then read the RX channels
//! back and see the route. The sim closes that loop: its replies are built in
//! the shapes captured from real hardware, and its state changes only when
//! the controller's requests say so.
//!
//! WHY ITS OWN ENCODERS. Replies are encoded here, from the upstream capture
//! layouts, rather than through the protocol modules' encoders. The sim is the
//! INDEPENDENT witness: if a parser and the sim were both built from the same
//! (possibly wrong) encoder, they would agree with each other and prove
//! nothing. The captured byte layouts are the ground truth both sides answer
//! to — see the tests at the bottom, which pin the sim to those layouts.
//!
//! WHY EACH SIM GETS ITS OWN 127.0.0.x. The controller keys devices by
//! address, and Dante answers ARC, CMC and settings on fixed ports. Two sims
//! on 127.0.0.1 would need the same fixed ports; two sims on 127.0.0.11 and
//! 127.0.0.12 (all of 127/8 is loopback on Linux) can each have ephemeral
//! ports, and [`PortMapTransport`] maps the fixed ones per address.
//!
//! Reference (public domain, Unlicense): chris-ritsen/network-audio-controller
//! `packages/netaudio/src/netaudio/dante/virtual_device.py` and
//! `virtual_device_requests.py` — the upstream virtual device this ports —
//! plus the request builders in `packages/netaudio-core/src/commands/` and the
//! response parsers in `packages/netaudio-core/src/parser.rs` /
//! `responses/`, which fix the byte layouts used here.

mod config;
mod device;
mod mdns;
mod network;
mod opcodes;
mod port_map;
#[cfg(test)]
mod test_support;
mod virtual_device;
mod wire;

pub use config::VirtualDeviceConfig;
pub use device::{DeviceState, PeerOp, Seen, SimChannel, SimRxFlow, SimTxFlow};
pub use network::{link, NotificationSink};
pub use opcodes::{
    CONMON_AES67_STATUS, CONMON_CLOCK_STATUS, CONMON_ENCODING_STATUS, CONMON_PROPERTY_CHANGE,
    CONMON_RX_CHANNEL_CHANGE, CONMON_RX_FLOW_CHANGE, CONMON_SAMPLE_RATE_STATUS, CONMON_TX_FLOW_CHANGE,
    CONMON_TX_LABEL_CHANGE,
};
pub use port_map::{arc_endpoint, PortMapTransport};
pub use virtual_device::VirtualDevice;
pub use wire::arc_reply;
