// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`PortMapTransport`]: default Dante ports → the ports a sim really bound.

use super::VirtualDevice;
use crate::transport::{Transport, TransportError};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Wraps a transport and rewrites (address, default port) to the port a sim
/// actually bound. Unmapped destinations pass through untouched — so a sim's
/// ARC port, already advertised over "mDNS", needs no entry.
pub struct PortMapTransport {
    inner: Arc<dyn Transport>,
    map: RwLock<HashMap<(IpAddr, u16), u16>>,
}

impl PortMapTransport {
    pub fn new(inner: Arc<dyn Transport>) -> Self {
        Self { inner, map: RwLock::new(HashMap::new()) }
    }

    /// Send `default_port` on `addr` to `actual_port` instead.
    pub fn map(&self, addr: IpAddr, default_port: u16, actual_port: u16) {
        self.map.write().unwrap_or_else(|p| p.into_inner()).insert((addr, default_port), actual_port);
    }

    /// Map every default port of `device`.
    pub fn add(&self, device: &VirtualDevice) {
        for (from, to) in device.port_map() {
            self.map(device.address(), from, to);
        }
    }

    /// Where a packet for `addr:port` really goes.
    pub fn resolve(&self, addr: IpAddr, port: u16) -> u16 {
        self.map.read().unwrap_or_else(|p| p.into_inner()).get(&(addr, port)).copied().unwrap_or(port)
    }
}

impl Transport for PortMapTransport {
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.inner.request(addr, self.resolve(addr, port), transaction_id, packet, timeout)
    }

    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError> {
        self.inner.send(addr, self.resolve(addr, port), packet)
    }
}

/// Convenience for callers that want the socket address a sim answers ARC on.
pub fn arc_endpoint(device: &VirtualDevice) -> SocketAddr {
    SocketAddr::new(device.address(), device.arc_port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;
    use crate::model::Advertisement;
    use crate::protocol::{DEVICE_CONTROL_PORT, PROTOCOL_ARC};
    use crate::sim::opcodes::OP_DEVICE_NAME;
    use crate::sim::VirtualDeviceConfig;
    use std::net::{Ipv4Addr, UdpSocket};
    #[test]
    fn a_virtual_device_answers_over_loopback_and_the_port_map_routes_to_it() {
        let dev = VirtualDevice::start(VirtualDeviceConfig::new("Loop", 2, 2)).expect("bind loopback");
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.send_to(&req(PROTOCOL_ARC, 0x0101, OP_DEVICE_NAME, &[0, 0]), arc_endpoint(&dev)).unwrap();
        let mut buf = [0u8; 512];
        let (n, from) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(from.ip(), dev.address());
        assert_eq!(&buf[10..n], b"Loop\0");

        let map = PortMapTransport::new(Arc::new(crate::transport::MockTransport::new()));
        map.add(&dev);
        assert_eq!(map.resolve(dev.address(), DEVICE_CONTROL_PORT), dev.control_port());
        assert_eq!(map.resolve(dev.address(), 9999), 9999);
        assert!(dev.advertisements().iter().any(|a| matches!(a,
            Advertisement::Resolved { service, port, .. } if service == "arc" && *port == dev.arc_port())));
        dev.stop();
    }
}
