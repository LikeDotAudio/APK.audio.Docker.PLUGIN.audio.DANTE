// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The two `ProtocolError` shorthands every ARC parser reaches for.

use super::super::ProtocolError;

/// Structurally wrong in a way worth a sentence.
pub(crate) fn malformed(why: impl Into<String>) -> ProtocolError {
    ProtocolError::Malformed(why.into())
}

/// Fewer bytes than the structure needs.
pub(crate) fn truncated(needed: usize, got: usize) -> ProtocolError {
    ProtocolError::Truncated { needed, got }
}
