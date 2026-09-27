// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Getting packets between linked sims and to a notification sink:
//! [`Publisher`], [`Peer`], [`deliver_peer_ops`] and [`link`].

use super::{DeviceState, PeerOp, VirtualDevice};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Where a sim's publications go: `(the sim's address, packet)`.
pub type NotificationSink = Arc<dyn Fn(IpAddr, &[u8]) + Send + Sync>;

/// Publications not yet delivered, and who (if anyone) to deliver them to.
#[derive(Default)]
pub(super) struct Publisher {
    pub(super) sink: Option<NotificationSink>,
    pub(super) pending: Vec<Vec<u8>>,
}

/// Keep at most this many undelivered publications (a sim nobody drains
/// must not grow without bound).
const MAX_PENDING: usize = 256;

impl Publisher {
    /// Deliver `packets` to the sink, or keep them for `take_notifications`.
    pub(super) fn deliver(me: &Mutex<Publisher>, from: IpAddr, packets: Vec<Vec<u8>>) {
        if packets.is_empty() {
            return;
        }
        let sink = {
            let mut p = me.lock().unwrap_or_else(|e| e.into_inner());
            match p.sink.clone() {
                Some(sink) => sink,
                None => {
                    p.pending.extend(packets);
                    let excess = p.pending.len().saturating_sub(MAX_PENDING);
                    p.pending.drain(..excess);
                    return;
                }
            }
        };
        // Outside the lock: the sink is usually `ControllerHandle::
        // feed_notification`, which may call back into anything.
        for packet in packets {
            sink(from, &packet);
        }
    }
}

/// Another sim this one can reach — held weakly, so linked sims never keep
/// each other alive.
#[derive(Clone)]
pub(super) struct Peer {
    state: std::sync::Weak<Mutex<DeviceState>>,
    publisher: std::sync::Weak<Mutex<Publisher>>,
    address: IpAddr,
}

pub(super) type Peers = Arc<Mutex<Vec<Peer>>>;

/// Hand `ops` to every linked peer (each ignores the ones not naming it),
/// delivering whatever the peer publishes as a result. One lock at a time,
/// so two sims routing to each other cannot deadlock.
pub(super) fn deliver_peer_ops(peers: &Peers, ops: Vec<PeerOp>) {
    if ops.is_empty() {
        return;
    }
    let peers = peers.lock().unwrap_or_else(|p| p.into_inner()).clone();
    for peer in peers {
        let (Some(state), Some(publisher)) = (peer.state.upgrade(), peer.publisher.upgrade()) else { continue };
        let published = {
            let mut s = state.lock().unwrap_or_else(|p| p.into_inner());
            for op in &ops {
                s.apply_peer_op(op);
            }
            std::mem::take(&mut s.outbox)
        };
        Publisher::deliver(&publisher, peer.address, published);
    }
}

/// Put sims on one network: each can now set up flows with the others, the
/// way a receiver asks its transmitter for a unicast flow when a route is
/// made. Routes present at power-on are replayed, so their transmitters get
/// their TX flows now. WHY explicit: tests run in parallel, each with its
/// own "Stagebox" — a global registry would wire them to each other.
pub fn link(devices: &[&VirtualDevice]) {
    for a in devices {
        let mut peers = a.peers.lock().unwrap_or_else(|p| p.into_inner());
        for b in devices.iter().filter(|b| !std::ptr::eq(**b, *a)) {
            if !peers.iter().any(|p| p.state.ptr_eq(&Arc::downgrade(&b.state))) {
                peers.push(Peer { state: Arc::downgrade(&b.state), publisher: Arc::downgrade(&b.publisher), address: b.address() });
            }
        }
    }
    for a in devices {
        let ops = {
            let mut s = a.lock();
            s.peer_ops.clear(); // superseded by the full replay below
            s.current_peer_ops()
        };
        deliver_peer_ops(&a.peers, ops);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::VirtualDeviceConfig;
    #[test]
    fn linked_sims_set_up_flows_with_each_other() {
        let stage = VirtualDevice::start(VirtualDeviceConfig::new("Stage", 2, 0).with_tx_names(&["Kick", "Snare"])).unwrap();
        let desk = VirtualDevice::start(VirtualDeviceConfig::new("Desk", 0, 2).with_subscription(1, "Snare", "Stage")).unwrap();
        assert!(stage.snapshot().tx_flows.is_empty(), "not linked: nobody told the stage");
        link(&[&stage, &desk]);
        let f = &stage.snapshot().tx_flows[&1];
        assert_eq!((f.receiver.as_deref(), f.channels.clone()), (Some("Desk"), vec![2]));
        assert_eq!(f.address, Some(match desk.address() {
            IpAddr::V4(a) => a,
            IpAddr::V6(_) => unreachable!(),
        }));
        assert!(!stage.take_notifications().is_empty(), "the stage published its TX flow change");
        stage.stop();
        desk.stop();
    }
}
