// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Page arithmetic and the `[0x0001, first, last]` channel query body.

use super::super::bytes::put_u16;

/// First channel (1-based) of 0-based `page` at `per_page` channels a page.
/// Saturates rather than wrapping past the u16 channel space.
pub(crate) fn page_start(page: u16, per_page: u16) -> u16 {
    page.saturating_mul(per_page).saturating_add(1)
}

/// Channel query body: `[0x0001, first, last]` (last 0 = "to the page end").
pub(crate) fn channel_query_body(first: u16, last: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(6);
    put_u16(&mut body, 1);
    put_u16(&mut body, first);
    put_u16(&mut body, last);
    body
}
