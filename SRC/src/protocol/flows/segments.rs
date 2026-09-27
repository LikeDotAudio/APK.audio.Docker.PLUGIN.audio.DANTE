// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The modern segmented-record walker: each segment starts `[words to next,
//! words to end]`, a zero second byte ends the record.

use super::super::ProtocolError;
use super::super::bytes::read_u16;
use super::super::wire::errors::malformed;

/// The segment starts of one modern record, and where it ends.
pub(super) struct Segments {
    pub(super) starts: Vec<usize>,
    pub(super) end: usize,
}

impl Segments {
    pub(super) fn walk(b: &[u8], at: usize) -> Result<Self, ProtocolError> {
        let mut starts = Vec::new();
        let mut seg = at;
        let end = loop {
            let (Some(next), Some(tail)) = (b.get(seg), b.get(seg + 1)) else {
                return Err(ProtocolError::Truncated { needed: seg + 2, got: b.len() });
            };
            if *next == 0 {
                return Err(malformed("zero-length flow segment"));
            }
            starts.push(seg);
            if *tail == 0 {
                break seg + 2;
            }
            let following = seg + 2 * usize::from(*next);
            if following > b.len() || starts.len() >= 32 {
                return Err(malformed("flow segments overrun the datagram"));
            }
            seg = following;
        };
        if starts.len() < 3 {
            return Err(malformed("flow record has too few segments"));
        }
        Ok(Segments { starts, end })
    }

    pub(super) fn bounds(&self, i: usize) -> Option<(usize, usize)> {
        Some((*self.starts.get(i)?, self.starts.get(i + 1).copied().unwrap_or(self.end)))
    }

    /// u16 at `off` within segment `i`, only if it fits inside the segment.
    pub(super) fn u16(&self, b: &[u8], i: usize, off: usize) -> Option<u16> {
        let (start, end) = self.bounds(i)?;
        (start + off + 2 <= end).then(|| read_u16(b, start + off)).flatten()
    }

    /// The one segment shaped `[n, n+2] count ids… trailer`: the channel
    /// slots. Two such segments is ambiguous → error; none → no channels.
    pub(super) fn slots(&self, b: &[u8]) -> Result<Vec<u16>, ProtocolError> {
        let mut found: Option<Vec<u16>> = None;
        for i in 0..self.starts.len() {
            let Some((start, end)) = self.bounds(i) else { continue };
            let Some(count) = self.u16(b, i, 2) else { continue };
            let size = 4 + 2 * usize::from(count) + 2;
            let Ok(words) = u8::try_from(size / 2) else { continue };
            if size != end - start || b.get(start..start + 2) != Some(&[words, words.wrapping_add(2)][..]) {
                continue;
            }
            if found.is_some() {
                return Err(malformed("two channel-slot segments"));
            }
            found = Some((0..usize::from(count)).map(|k| read_u16(b, start + 4 + 2 * k).unwrap_or(0)).collect());
        }
        Ok(found.unwrap_or_default())
    }
}
