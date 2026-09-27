// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! What a [`VirtualDevice`] would announce over "mDNS": its advertisements,
//! their goodbyes, and the `arcp_vers` that says its flow generation.

use super::{DeviceState, VirtualDevice};
use crate::model::Advertisement;
use crate::protocol::PROTOCOL_ARC_280F;
use std::collections::BTreeMap;

impl VirtualDevice {
    /// The mDNS advertisements a real device would announce for its current
    /// name: `arc` (on the sim's ARC port), `cmc` (its control port) and one
    /// `chan` per TX channel.
    pub fn advertisements(&self) -> Vec<Advertisement> {
        let s = self.lock();
        let name = s.name.clone();
        let hostname = format!("{name}.local.");
        let addresses = vec![self.address()];
        let mac_hex: String = s.mac.iter().map(|b| format!("{b:02x}")).collect();
        let mut out = Vec::new();
        let txt = |pairs: &[(&str, String)]| -> BTreeMap<String, String> {
            pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
        };
        out.push(Advertisement::Resolved {
            service: "arc".into(),
            fullname: format!("{name}._netaudio-arc._udp.local."),
            device: name.clone(),
            channel: None,
            hostname: hostname.clone(),
            addresses: addresses.clone(),
            port: self.arc_port,
            txt: txt(&[
                ("arcp_vers", arcp_vers(&s).into()),
                ("arcp_min", "0.2.4".into()),
                ("router_vers", "4.0.2".into()),
                ("router_info", s.model.clone()),
                ("mf", s.manufacturer.clone()),
                ("model", s.model.clone()),
            ]),
        });
        out.push(Advertisement::Resolved {
            service: "cmc".into(),
            fullname: format!("{name}._netaudio-cmc._udp.local."),
            device: name.clone(),
            channel: None,
            hostname: hostname.clone(),
            addresses: addresses.clone(),
            port: self.control_port,
            txt: txt(&[
                ("id", format!("{mac_hex}0000")),
                ("process", "0".into()),
                ("cmcp_vers", "1.2.0".into()),
                ("cmcp_min", "1.0.0".into()),
                ("server_vers", "4.0.2".into()),
                ("mf", s.manufacturer.clone()),
                ("model", s.model.clone()),
            ]),
        });
        for (i, ch) in s.tx.iter().enumerate() {
            out.push(Advertisement::Resolved {
                service: "chan".into(),
                fullname: format!("{}@{name}._netaudio-chan._udp.local.", ch.name()),
                device: name.clone(),
                channel: Some(ch.name().to_string()),
                hostname: hostname.clone(),
                addresses: addresses.clone(),
                port: self.arc_port,
                txt: txt(&[
                    ("txtvers", "2".into()),
                    ("id", (i + 1).to_string()),
                    ("rate", s.sample_rate.to_string()),
                    ("en", s.encoding.to_string()),
                    ("enc", s.encoding.to_string()),
                    ("latency_ns", s.latency_ns.to_string()),
                ]),
            });
        }
        out
    }

    /// The goodbyes (`Removed`) for everything [`advertisements`] announces.
    pub fn goodbyes(&self) -> Vec<Advertisement> {
        self.advertisements()
            .into_iter()
            .filter_map(|a| match a {
                Advertisement::Resolved { service, fullname, device, .. } => {
                    Some(Advertisement::Removed { service, fullname, device })
                }
                Advertisement::Removed { .. } => None,
            })
            .collect()
    }
}

/// What the `arc` TXT says the ARC version is: the modern flow generation's
/// version when the sim speaks and advertises it, else upstream's 2.7.41.
fn arcp_vers(s: &DeviceState) -> &'static str {
    match (s.modern_flows, s.advertise_flow_generation) {
        (Some(PROTOCOL_ARC_280F), true) => "2.8.15",
        (Some(_), true) => "2.8.9",
        _ => "2.7.41",
    }
}
