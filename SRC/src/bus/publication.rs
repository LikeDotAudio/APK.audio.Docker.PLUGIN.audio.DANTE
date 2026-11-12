// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`Publication`], a decided publish, and [`spawn_publisher`] — the one
//! thread allowed to wait on the broker.

use std::sync::mpsc::Sender;

/// One MQTT publish, decided but not yet sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub topic: String,
    pub payload: Vec<u8>,
    pub retain: bool,
    /// QoS 0 when true — a dropped meter sample is replaced in a second; a
    /// dropped retained leaf is wrong until the next change.
    pub lossy: bool,
}

impl Publication {
    pub fn retained(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        Self { topic: topic.into(), payload: payload.into(), retain: true, lossy: false }
    }
    pub fn ephemeral(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        Self { topic: topic.into(), payload: payload.into(), retain: false, lossy: false }
    }
    /// A zero-length retained publish — MQTT's way of deleting a retained topic.
    pub fn clear(topic: impl Into<String>) -> Self {
        Self::retained(topic, Vec::new())
    }
    pub fn payload_str(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }
}

/// The one thread allowed to wait on the broker. Returns the sender the hook
/// (and the command intake) queue onto.
pub fn spawn_publisher(client: rumqttc::Client) -> Sender<Publication> {
    let (tx, rx) = std::sync::mpsc::channel::<Publication>();
    std::thread::Builder::new()
        .name("dante:publisher".into())
        .spawn(move || {
            for p in rx {
                let qos = if p.lossy { rumqttc::QoS::AtMostOnce } else { rumqttc::QoS::AtLeastOnce };
                apk_plugin_runner::loopback::published(client.publish(p.topic, qos, p.retain, p.payload).is_ok());
            }
        })
        .map(|_| ())
        .unwrap_or_else(|e| apk_plugin_runner::elog!(error, "❌ [DANTE] publisher thread did not start: {e}"));
    tx
}
