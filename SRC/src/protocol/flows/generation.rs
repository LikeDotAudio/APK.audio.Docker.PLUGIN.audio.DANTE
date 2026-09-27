// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Which flow family a device speaks, and the start-based requests over it.

use super::super::wire::envelope::is_modern;
use super::super::{ProtocolError, Request};
use super::requests::{request_rx_flows_2809, request_rx_flows_from, request_tx_flows_2809, request_tx_flows_from};

/// The flow command family a device answers. WHY IT MATTERS: a device on
/// modern firmware may refuse the legacy 0x2200/0x3200 queries outright, and
/// a legacy device does not know 0x2600/0x3600 — asking the wrong one reads
/// as "no flows", which is a lie on the routing view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowGeneration {
    /// 0x2729 · 0x2200 / 0x3200, paged by start flow.
    Legacy,
    /// 0x2809 or 0x280F (the protocol id) · 0x2600 / 0x3600.
    Modern(u16),
}

impl FlowGeneration {
    pub fn protocol_id(self) -> u16 {
        match self {
            FlowGeneration::Legacy => super::super::PROTOCOL_ARC_2729,
            FlowGeneration::Modern(id) => id,
        }
    }

    /// What the device already told us, turned into the family to try first.
    /// `arcp_vers` (mDNS `arc` TXT) names the modern protocol id outright
    /// (2.8.9 → 0x2809, 2.8.15 → 0x280F); the channel-count capability bit
    /// 0x1000 (`arc::ChannelCount::modern_flow_authoring`) is the device's own
    /// claim — upstream picks the 0x3600 inventory from it. Either one makes
    /// the device modern; the version only picks WHICH modern id.
    pub fn preferred(arcp_vers: Option<&str>, modern_capability: Option<bool>) -> Self {
        let advertised = arcp_vers.and_then(arc_protocol_for_version).filter(|id| is_modern(*id));
        match (advertised, modern_capability) {
            (Some(id), _) => FlowGeneration::Modern(id),
            (None, Some(true)) => FlowGeneration::Modern(super::super::PROTOCOL_ARC_2809),
            _ => FlowGeneration::Legacy,
        }
    }

    /// `self` first, then the other families, each once — the fallback order
    /// when the first choice is refused.
    pub fn with_fallbacks(self) -> Vec<FlowGeneration> {
        let mut out = vec![self];
        for g in [
            FlowGeneration::Legacy,
            FlowGeneration::Modern(super::super::PROTOCOL_ARC_2809),
            FlowGeneration::Modern(super::super::PROTOCOL_ARC_280F),
        ] {
            if !out.contains(&g) {
                out.push(g);
            }
        }
        out
    }
}

/// `arcp_vers` → ARC protocol id: `major.minor.patch` packed as nibble,
/// nibble, byte (upstream `_arc_version_protocol_identifier`): "2.8.9" →
/// 0x2809, "2.7.41" → 0x2729. `None` for anything not shaped so.
pub fn arc_protocol_for_version(version: &str) -> Option<u16> {
    let mut parts = version.trim().split('.');
    let (Some(a), Some(b), Some(c), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let num = |s: &str| (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).then(|| s.parse::<u16>().ok()).flatten();
    let (major, minor, patch) = (num(a)?, num(b)?, num(c)?);
    (major <= 0xF && minor <= 0xF && patch <= 0xFF).then_some((major << 12) | (minor << 8) | patch)
}

/// TX flows from flow `start` in generation `g`. Modern TX status has only a
/// verified FIRST page (upstream refuses to build any other), so a modern
/// `start > 1` is `Ok(None)` — "nothing more can be asked", not an error.
pub fn request_tx_flows_in(g: FlowGeneration, txn: u16, start: u16) -> Result<Option<Request>, ProtocolError> {
    match g {
        FlowGeneration::Legacy => Ok(Some(request_tx_flows_from(txn, start))),
        FlowGeneration::Modern(_) if start > 1 => Ok(None),
        FlowGeneration::Modern(id) => request_tx_flows_2809(id, txn).map(Some),
    }
}

/// RX flows from flow `start` in generation `g`.
pub fn request_rx_flows_in(g: FlowGeneration, txn: u16, start: u16) -> Result<Request, ProtocolError> {
    match g {
        FlowGeneration::Legacy => Ok(request_rx_flows_from(txn, start)),
        FlowGeneration::Modern(id) => request_rx_flows_2809(id, txn, start.max(1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::requests::{request_rx_flows, request_tx_flows};
    use crate::protocol::wire::test_support::hex;
    use crate::protocol::{PROTOCOL_ARC_2729, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F};

    #[test]
    fn generation_follows_the_version_then_the_capability_bit() {
        assert_eq!(arc_protocol_for_version("2.8.9"), Some(PROTOCOL_ARC_2809));
        assert_eq!(arc_protocol_for_version("2.8.15"), Some(PROTOCOL_ARC_280F));
        assert_eq!(arc_protocol_for_version("2.7.41"), Some(PROTOCOL_ARC_2729));
        for bad in ["", "2.8", "2.8.9.1", "2.x.9", "16.0.0", "2.8.256", "-2.8.9"] {
            assert_eq!(arc_protocol_for_version(bad), None, "{bad}");
        }
        use FlowGeneration::*;
        assert_eq!(FlowGeneration::preferred(Some("2.8.15"), None), Modern(PROTOCOL_ARC_280F));
        assert_eq!(FlowGeneration::preferred(Some("2.7.41"), Some(true)), Modern(PROTOCOL_ARC_2809));
        assert_eq!(FlowGeneration::preferred(Some("2.7.41"), Some(false)), Legacy);
        assert_eq!(FlowGeneration::preferred(None, None), Legacy);
        assert_eq!(Legacy.with_fallbacks(), vec![Legacy, Modern(PROTOCOL_ARC_2809), Modern(PROTOCOL_ARC_280F)]);
        assert_eq!(Modern(PROTOCOL_ARC_280F).with_fallbacks()[1], Legacy);
        // Start-based requests: legacy any start, modern TX first page only.
        assert_eq!(&request_tx_flows_in(Legacy, 1, 5).unwrap().unwrap().bytes[12..14], &[0, 5]);
        assert_eq!(request_tx_flows_in(Legacy, 1, 17).unwrap().unwrap().bytes, request_tx_flows(1, 1).bytes);
        assert!(request_tx_flows_in(Modern(PROTOCOL_ARC_2809), 1, 2).unwrap().is_none());
        assert_eq!(
            request_tx_flows_in(Modern(PROTOCOL_ARC_2809), 0x292c, 1).unwrap().unwrap().bytes,
            request_tx_flows_2809(PROTOCOL_ARC_2809, 0x292c).unwrap().bytes
        );
        assert_eq!(
            request_rx_flows_in(Modern(PROTOCOL_ARC_2809), 0x2857, 16).unwrap().bytes,
            hex("28090022285736000000000000000000000100100000000000000000830283060310")
        );
        assert_eq!(request_rx_flows_in(Legacy, 0x033a, 1).unwrap().bytes, request_rx_flows(0x033a, 0).bytes);
    }
}
