// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Subscription status vocabulary: Audinate's status table and the
//! `SubscriptionStatus` ⇄ (status code, receiver health) translation.

use super::consts::RECEIVER_HEALTHY;
use crate::model::SubscriptionStatus;

/// Audinate's subscription status table: (code, identifier, words, detail).
/// Identifiers + details are upstream's observed table (0x0000–0x00FF swept
/// on an A32 with receiver health 0x0101); the short words are Dante
/// Controller's presentation labels. Codes absent here are `Unknown`.
const STATUS_TABLE: &[(u16, &str, &str, &str)] = &[
    (0x0000, "NONE", "Not subscribed", "No subscription for this channel"),
    (0x0002, "RESOLVED", "Resolved", "Channel name has been found, but not yet processed"),
    (0x0003, "RESOLVE_FAIL", "Resolve failed", "An error occurred while trying to resolve the channel name"),
    (0x0004, "SUBSCRIBE_SELF", "Subscribed (self)", "Subscribed to own TX channels (local loopback)"),
    (0x0005, "RESOLVED_NONE", "Source not present", "Channel name explicitly does not exist on this network"),
    (0x0007, "IDLE", "Idle", "A flow is configured but lacks information to establish audio"),
    (0x0008, "IN_PROGRESS", "Establishing flow", "Channel name found and processed; setting up flow now"),
    (0x0009, "DYNAMIC", "Subscribed (unicast)", "Active subscription to an automatically configured flow"),
    (0x000a, "STATIC", "Subscribed (multicast)", "Active subscription to a manually configured flow"),
    (0x000e, "MANUAL", "Manually configured", "Manual flow configuration bypassing the subscription process"),
    (0x000f, "NO_CONNECTION", "No connection", "Name found but the receiver could not communicate with the transmitter"),
    (0x0010, "CHANNEL_FORMAT", "Channel format mismatch", "Channel formats do not match"),
    (0x0011, "BUNDLE_FORMAT", "Multicast flow format mismatch", "Flow formats do not match"),
    (0x0012, "NO_RX", "No more flows (Rx)", "Receiver is out of resources (e.g. flows)"),
    (0x0013, "RX_FAIL", "Receiver setup failed", "Receiver couldn't set up the flow"),
    (0x0014, "NO_TX", "No more flows (Tx)", "Transmitter is out of resources (e.g. flows)"),
    (0x0015, "TX_FAIL", "Transmitter setup failed", "Transmitter couldn't set up the flow"),
    (0x0016, "QOS_FAIL_RX", "Rx bandwidth exceeded", "Receiver got a QoS failure setting up the flow"),
    (0x0017, "QOS_FAIL_TX", "Tx bandwidth exceeded", "Transmitter got a QoS failure setting up the flow"),
    (0x0018, "TX_REJECTED_ADDR", "Address rejected by transmitter", "Tx rejected the address given by rx (usually ARP failure)"),
    (0x0019, "INVALID_MSG", "Request rejected by transmitter", "Transmitter rejected the bundle request as invalid"),
    (0x001a, "CHANNEL_LATENCY", "Incorrect channel latencies", "Tx channel latency higher than maximum supported Rx latency"),
    (0x001b, "CLOCK_DOMAIN", "Clock domain mismatch", "Tx and Rx are in different clock subdomains"),
    (0x001c, "UNSUPPORTED", "Unsupported feature", "Attempt to use an unsupported feature"),
    (0x001d, "RX_LINK_DOWN", "Receiver link down", "All Rx links are down"),
    (0x001e, "TX_LINK_DOWN", "Transmitter link down", "All Tx links are down"),
    (0x001f, "DYNAMIC_PROTOCOL", "Dynamic protocol", "Can't find suitable protocol for dynamic connection"),
    (0x0020, "INVALID_CHANNEL", "Invalid channel", "Channel does not exist (e.g. no such local channel)"),
    (0x0021, "TX_SCHEDULER_FAILURE", "Tx scheduler failure", "Tx scheduler failure"),
    (0x0022, "SUBSCRIBE_SELF_POLICY", "Self-subscription not allowed", "The subscription to self was disallowed by the device"),
    (0x0023, "TX_NOT_READY", "External transmitter not ready", "There is an external issue with the Tx channel"),
    (0x0024, "RX_NOT_READY", "External receiver not ready", "There is an external issue with the Rx channel"),
    (0x0025, "TX_FANOUT_LIMIT_REACHED", "No more unicast flows (Tx)", "Tx device cannot support additional unicast flows"),
    (0x0026, "TX_CHANNEL_ENCRYPTED", "Encryption unsupported (Rx)", "Rx device does not support the signal encryption"),
    (0x0027, "TX_RESPONSE_UNEXPECTED", "Unexpected transmitter response", "Unexpected response from Tx device"),
    (0x0040, "TEMPLATE_MISMATCH_DEVICE", "Template device mismatch", "Template and subscription device names don't match"),
    (0x0041, "TEMPLATE_MISMATCH_FORMAT", "Template format mismatch", "Template flow and channel formats don't match"),
    (0x0042, "TEMPLATE_MISSING_CHANNEL", "Template missing channel", "The channel is not part of the given multicast flow"),
    (0x0043, "TEMPLATE_MISMATCH_CONFIG", "Template configuration mismatch", "Template configuration made the subscription impossible"),
    (0x0044, "TEMPLATE_FULL", "Template full", "The unicast template is full"),
    (0x0045, "RX_UNSUPPORTED_SUB_MODE", "Unsupported subscription mode (Rx)", "Rx has no supported subscription mode (unicast/multicast)"),
    (0x0046, "TX_UNSUPPORTED_SUB_MODE", "Unsupported subscription mode (Tx)", "Tx has no supported subscription mode (unicast/multicast)"),
    (0x0060, "TX_ACCESS_CONTROL_DENIED", "Access denied by transmitter", "Tx access control denied the request"),
    (0x0061, "TX_ACCESS_CONTROL_PENDING", "Access pending at transmitter", "Tx access control request is in progress"),
    (0x0070, "HDCP_NEGOTIATION_FAILED", "HDCP negotiation failed", "HDCP key negotiation failed"),
    (0x0071, "RX_ENCRYPTION_UNSUPPORTED", "Encryption unsupported (Rx)", "Tx requires encryption the Rx does not support"),
    (0x0072, "RX_TRANSPORT_UNSUPPORTED", "Transport unsupported (Rx)", "Tx requires a transport protocol the Rx does not support"),
    (0x00ff, "SYSTEM_FAIL", "System failure", "Unexpected system failure"),
];

fn status_entry(code: u16) -> Option<&'static (u16, &'static str, &'static str, &'static str)> {
    STATUS_TABLE.iter().find(|e| e.0 == code)
}

/// Audinate's identifier for a status code (`"NO_CONNECTION"`), if known.
/// Code 1 has none on its own — it needs the receiver-health word.
pub fn status_identifier(code: u16) -> Option<&'static str> {
    status_entry(code).map(|e| e.1)
}

/// Audinate's one-sentence explanation of a status code, if known.
pub fn status_detail(code: u16) -> Option<&'static str> {
    status_entry(code).map(|e| e.3)
}

impl SubscriptionStatus {
    /// Translate a subscription status code with no receiver-health context.
    /// Code 1 is ambiguous without it (DYNAMIC vs UNRESOLVED) and becomes
    /// `Unknown(1)`; prefer [`SubscriptionStatus::from_codes`] when the
    /// health word is on the wire (it always is, in both RX formats).
    pub fn from_code(code: u16) -> Self {
        Self::from_codes(code, None)
    }

    /// Translate (subscription status, receiver health). The grouping follows
    /// upstream's observed `summary` column: NONE → `None`, CONNECTED →
    /// connected variants, IN_PROGRESS → `InProgress`, ERROR/WARNING →
    /// `Failed(code)` (code kept, `label()` names it).
    ///
    /// Lossy by design where the model has fewer words than Audinate:
    /// IDLE (7) reads as `None`, RESOLVED (2) as `InProgress`, MANUAL (0x0E)
    /// as `ConnectedUnicast` — `code()` then gives the canonical code.
    pub fn from_codes(code: u16, receiver_status: Option<u16>) -> Self {
        match code {
            0x0000 | 0x0007 => SubscriptionStatus::None,
            0x0001 => match receiver_status {
                Some(RECEIVER_HEALTHY) => SubscriptionStatus::ConnectedUnicast,
                Some(0) => SubscriptionStatus::Unresolved,
                _ => SubscriptionStatus::Unknown(1),
            },
            0x0002 | 0x0008 => SubscriptionStatus::InProgress,
            0x0004 => SubscriptionStatus::SelfLoop,
            0x0009 | 0x000e => SubscriptionStatus::ConnectedUnicast,
            0x000a => SubscriptionStatus::ConnectedMulticast,
            c if status_entry(c).is_some() => SubscriptionStatus::Failed(c),
            c => SubscriptionStatus::Unknown(c),
        }
    }

    /// The canonical wire code for this status (what a simulator writes).
    pub fn code(&self) -> u16 {
        match self {
            SubscriptionStatus::None => 0x0000,
            SubscriptionStatus::Unresolved => 0x0001,
            SubscriptionStatus::SelfLoop => 0x0004,
            SubscriptionStatus::InProgress => 0x0008,
            SubscriptionStatus::ConnectedUnicast => 0x0009,
            SubscriptionStatus::ConnectedMulticast => 0x000a,
            SubscriptionStatus::Failed(c) | SubscriptionStatus::Unknown(c) => *c,
        }
    }

    /// The receiver-health word that goes beside `code()` on the wire, chosen
    /// so `from_codes(s.code(), Some(s.receiver_status_code())) == s`.
    pub fn receiver_status_code(&self) -> u16 {
        match self {
            SubscriptionStatus::None | SubscriptionStatus::Unresolved => 0,
            // Neither 0 nor 0x0101: keeps an ambiguous code 1 ambiguous.
            SubscriptionStatus::Unknown(1) => 1,
            _ => RECEIVER_HEALTHY,
        }
    }

    /// Short human words, Dante Controller's own where it has them.
    pub fn label(&self) -> &'static str {
        match self {
            SubscriptionStatus::None => "Not subscribed",
            SubscriptionStatus::ConnectedUnicast => "Subscribed (unicast)",
            SubscriptionStatus::ConnectedMulticast => "Subscribed (multicast)",
            SubscriptionStatus::SelfLoop => "Subscribed (self)",
            SubscriptionStatus::Unresolved => "Unresolved",
            SubscriptionStatus::InProgress => "Establishing flow",
            SubscriptionStatus::Failed(c) | SubscriptionStatus::Unknown(c) => {
                status_entry(*c).map_or("Unknown subscription status", |e| e.2)
            }
        }
    }

    /// True when audio is (believed to be) flowing into the channel.
    pub fn is_connected(&self) -> bool {
        matches!(
            self,
            SubscriptionStatus::ConnectedUnicast | SubscriptionStatus::ConnectedMulticast | SubscriptionStatus::SelfLoop
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_follow_audinates_table() {
        use SubscriptionStatus as S;
        assert_eq!(S::from_code(0), S::None);
        assert_eq!(S::from_code(9), S::ConnectedUnicast);
        assert_eq!(S::from_code(0x0a), S::ConnectedMulticast);
        assert_eq!(S::from_code(4), S::SelfLoop);
        assert_eq!(S::from_code(8), S::InProgress);
        assert_eq!(S::from_code(0x0f), S::Failed(0x0f));
        assert_eq!(S::from_code(0x0f).label(), "No connection");
        assert_eq!(S::from_code(0x00ff), S::Failed(0xff));
        assert_eq!(S::from_code(0x0006), S::Unknown(6));
        assert_eq!(S::from_code(0x1234), S::Unknown(0x1234));
        assert_eq!(S::from_code(0x1234).label(), "Unknown subscription status");
        // Code 1 needs the receiver-health word (upstream: "receiver_context_required").
        assert_eq!(S::from_code(1), S::Unknown(1));
        assert_eq!(S::from_codes(1, Some(0x0101)), S::ConnectedUnicast);
        assert_eq!(S::from_codes(1, Some(0)), S::Unresolved);
        assert_eq!(S::from_codes(1, Some(0x0102)), S::Unknown(1));
        assert!(S::ConnectedMulticast.is_connected() && S::SelfLoop.is_connected());
        assert!(!S::Unresolved.is_connected() && !S::Failed(0x10).is_connected());
        assert_eq!(status_identifier(0x25), Some("TX_FANOUT_LIMIT_REACHED"));
    }

    #[test]
    fn every_status_round_trips_through_its_wire_pair() {
        // Upstream sweep: every code 0..=0xFF (and beyond) decodes to something.
        for code in 0..=u16::MAX {
            for health in [None, Some(0), Some(0x0101)] {
                let s = SubscriptionStatus::from_codes(code, health);
                assert_eq!(SubscriptionStatus::from_codes(s.code(), Some(s.receiver_status_code())), s, "{code:#x}");
                if code > 0xff {
                    assert_eq!(s, SubscriptionStatus::Unknown(code));
                }
            }
        }
    }
}
