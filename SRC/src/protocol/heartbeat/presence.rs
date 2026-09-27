// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! What one signal-presence byte means.

/// What a signal-presence byte means (Audinate's bands, per the reference).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalPresence {
    /// `0x00`
    Clipping,
    /// `0x01..=0x7B`
    Present,
    /// `0x7C..=0xFD`
    BelowThreshold,
    /// `0xFE`
    Muted,
    /// `0xFF`
    Unknown,
}

impl SignalPresence {
    pub fn classify(raw: u8) -> Self {
        match raw {
            0x00 => Self::Clipping,
            0x01..=0x7B => Self::Present,
            0x7C..=0xFD => Self::BelowThreshold,
            0xFE => Self::Muted,
            0xFF => Self::Unknown,
        }
    }
    /// Is there audio? `None` when the device does not know.
    pub fn has_signal(self) -> Option<bool> {
        match self {
            Self::Clipping | Self::Present => Some(true),
            Self::BelowThreshold | Self::Muted => Some(false),
            Self::Unknown => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Clipping => "clipping",
            Self::Present => "signal_present",
            Self::BelowThreshold => "below_threshold",
            Self::Muted => "muted",
            Self::Unknown => "unknown",
        }
    }
}
