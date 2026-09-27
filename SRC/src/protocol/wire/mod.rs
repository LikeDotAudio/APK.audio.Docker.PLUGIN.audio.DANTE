// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! ARC framing and record helpers shared by `arc`, `subscription`, `flows`
//! (and, for its test helpers, `conmon`). One job per file:
//!
//! | File           | Owns                                                        |
//! |----------------|-------------------------------------------------------------|
//! | `envelope`     | the 10-byte ARC header: split, check, build, reply          |
//! | `errors`       | the `malformed` / `truncated` shorthands                    |
//! | `names`        | the Dante naming rules                                      |
//! | `paging`       | page origin and the `[0001, first, last]` query body        |
//! | `format`       | the 16-byte channel format block writer                     |
//! | `strings`      | pointer-to-C-string reads, the string-heap writer           |
//! | `records`      | modern pages: counts, pointer tables, overlap, media types  |
//! | `test_support` | `hex`, `fix_length`, truncation and garbage sweeps (tests)  |
//!
//! `bytes` stays the byte-level leaf; nothing here re-implements it.

pub(crate) mod envelope;
pub(crate) mod errors;
pub(crate) mod format;
pub(crate) mod names;
pub(crate) mod paging;
pub(crate) mod records;
pub(crate) mod strings;
#[cfg(test)]
pub(crate) mod test_support;

