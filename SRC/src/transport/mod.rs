// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Transport — the ONLY place Dante control bytes meet a socket.
//!
//! Owns: sending a [`Request`](crate::protocol::Request) to a device and
//! waiting for the reply whose transaction id matches; the multicast
//! listeners (heartbeat, conmon notifications, metering). The controller is
//! written against the [`Transport`] trait so a test drives it with
//! [`MockTransport`] or the virtual device in `sim`, never a real network.
//!
//! Implementations. Reference (public domain, Unlicense): chris-ritsen/
//! network-audio-controller `packages/netaudio-core/src/client.rs`
//! (`request_to` / `wait_for_response`) and `netif.rs` (source-address and
//! host-MAC lookup). Ported, then reshaped for a shared, multi-threaded
//! controller.

mod contract;
mod local_ip;
mod local_mac;
mod mock;
mod multicast;
mod packet;
#[cfg(test)]
mod test_support;
mod udp;

pub use contract::{Transport, TransportError};
pub use local_ip::{local_ipv4_addrs, local_ipv4_for};
pub use local_mac::{local_mac_for, mac_of_iface};
pub use mock::MockTransport;
pub use multicast::{ListenerHandle, MulticastListener};
pub use udp::UdpTransport;
