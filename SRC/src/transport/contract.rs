// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! What the controller is written against: the [`Transport`] trait and its
//! [`TransportError`].

use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// No reply inside the timeout, after every retry.
    Timeout,
    /// The OS said no — bind, send or receive failed.
    Io(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Timeout => write!(f, "no reply (timeout)"),
            TransportError::Io(e) => write!(f, "i/o: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Request/response over UDP. Implementations must be safe to share between
/// the controller's worker threads.
pub trait Transport: Send + Sync {
    /// Send `packet` to `addr:port` and return the first reply that carries
    /// `transaction_id` (bytes 4..6 of ARC/CMC packets), or an error.
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError>;

    /// Fire and forget.
    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError>;
}
