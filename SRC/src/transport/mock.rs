// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`MockTransport`]: scripted by (port, opcode), records what was sent. No
//! sockets at all.

use super::contract::{Transport, TransportError};
use super::packet::{opcode_of, transaction_id_of};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Responder = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// A scripted transport for tests: no sockets at all.
///
/// Script it with [`on`](MockTransport::on) — keyed by (port, opcode), the
/// opcode read from bytes 6..8 of the request — and read back everything the
/// code under test transmitted with [`sent`](MockTransport::sent). A request
/// with no script, or whose script returns `None`, times out — which is how a
/// test plays a silent or unplugged device.
///
/// Scripts are added through `&self`, so a mock already wrapped in the
/// `Arc<dyn Transport>` the controller holds can still be re-scripted mid-test.
#[derive(Default)]
pub struct MockTransport {
    scripts: Mutex<HashMap<(u16, u16), Responder>>,
    sent: Mutex<Vec<(IpAddr, u16, Vec<u8>)>>,
}

impl MockTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Answer requests to `port` with `opcode` by calling `reply(request)`.
    /// A later `on` for the same key replaces the earlier one.
    pub fn on(
        &self,
        port: u16,
        opcode: u16,
        reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> &Self {
        if let Ok(mut s) = self.scripts.lock() {
            s.insert((port, opcode), Arc::new(reply));
        }
        self
    }

    /// Remove the script for (port, opcode) — the device goes quiet.
    pub fn forget(&self, port: u16, opcode: u16) {
        if let Ok(mut s) = self.scripts.lock() {
            s.remove(&(port, opcode));
        }
    }

    /// Every datagram handed to `request` or `send`, in order.
    pub fn sent(&self) -> Vec<(IpAddr, u16, Vec<u8>)> {
        self.sent.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn clear_sent(&self) {
        if let Ok(mut s) = self.sent.lock() {
            s.clear();
        }
    }

    fn record(&self, addr: IpAddr, port: u16, packet: &[u8]) {
        if let Ok(mut s) = self.sent.lock() {
            s.push((addr, port, packet.to_vec()));
        }
    }
}

impl Transport for MockTransport {
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        _timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.record(addr, port, packet);
        let Some(opcode) = opcode_of(packet) else {
            return Err(TransportError::Timeout);
        };
        // Clone the responder out so the script runs without the lock held —
        // a script may itself call `on`/`sent`.
        let responder = self
            .scripts
            .lock()
            .ok()
            .and_then(|s| s.get(&(port, opcode)).cloned());
        let reply = responder.and_then(|r| r(packet)).ok_or(TransportError::Timeout)?;
        // Hold the mock to the same rule as the wire: a reply carrying the
        // wrong id is not an answer.
        if transaction_id_of(&reply) != Some(transaction_id) {
            return Err(TransportError::Timeout);
        }
        Ok(reply)
    }

    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError> {
        self.record(addr, port, packet);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::test_support::*;

    #[test]
    fn mock_answers_by_port_and_opcode_and_records() {
        let m = MockTransport::new();
        m.on(4440, 0x1000, |req| {
            let mut r = req.to_vec();
            r[9] = 1;
            Some(r)
        })
        .on(8800, 0x1000, |_| None);
        let ok = m.request(LO, 4440, 11, &packet(11, 0x1000), Duration::ZERO).expect("scripted");
        assert_eq!(ok[9], 1);
        // Same opcode, other port: scripted to stay silent.
        assert_eq!(m.request(LO, 8800, 12, &packet(12, 0x1000), Duration::ZERO), Err(TransportError::Timeout));
        // Unscripted opcode.
        assert_eq!(m.request(LO, 4440, 13, &packet(13, 0x2000), Duration::ZERO), Err(TransportError::Timeout));
        // Too short to carry an opcode.
        assert_eq!(m.request(LO, 4440, 14, &[0, 1, 2], Duration::ZERO), Err(TransportError::Timeout));
        m.send(LO, 8700, &[9, 9]).expect("send");
        let sent = m.sent();
        assert_eq!(sent.len(), 5);
        assert_eq!(sent[0], (LO, 4440, packet(11, 0x1000)));
        assert_eq!(sent[4], (LO, 8700, vec![9, 9]));
        m.clear_sent();
        assert!(m.sent().is_empty());
    }

    #[test]
    fn mock_rejects_a_reply_with_the_wrong_txn_and_can_be_rescripted() {
        let m = Arc::new(MockTransport::new());
        m.on(4440, 1, |_| Some(packet(999, 1)));
        assert_eq!(m.request(LO, 4440, 1, &packet(1, 1), Duration::ZERO), Err(TransportError::Timeout));
        // Rescript through the Arc the controller would hold.
        let as_dyn: Arc<dyn Transport> = m.clone();
        m.on(4440, 1, |req| Some(req.to_vec()));
        assert!(as_dyn.request(LO, 4440, 1, &packet(1, 1), Duration::ZERO).is_ok());
        m.forget(4440, 1);
        assert!(as_dyn.request(LO, 4440, 1, &packet(1, 1), Duration::ZERO).is_err());
    }
}
