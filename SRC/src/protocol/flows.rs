// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Audio flows — what a device actually puts on (or takes off) the wire —
//! SANS-IO.
//!
//! Owns: reading a device's transmit and receive flows, and creating or
//! deleting a multicast transmit flow. Subscriptions (`subscription.rs`) are
//! the operator's intent; flows are how the devices carried it out, so the
//! controller reads both.
//!
//! | Operation        | Legacy flow protocol (0x2729 / 0x2801) | Modern ARC (0x2809 / 0x280F)      |
//! |------------------|----------------------------------------|-----------------------------------|
//! | TX flows         | `0x2200`, pointer table of records     | `0x2600`, segmented records       |
//! | RX flows         | `0x3200`, endpoints + slot bitmaps     | `0x3600`, fixed 84/92-byte records|
//! | create multicast | `0x2201` (caller picks the slot)       | `0x2601` (device picks the id)    |
//! | delete           | `0x2202`                               | `0x2602` (verified for id 2 only) |
//!
//! `parse_tx_flows` / `parse_rx_flows` read BOTH generations (the reply's own
//! protocol id + opcode says which). `request_create_multicast_flow` is the
//! modern allocation — the device chooses the flow id, so the caller need not
//! know the free slots; `request_delete_flow` is the legacy delete, which
//! every flow-capable device answers.
//!
//! WHY MUCH IS LEFT UNDECODED. Upstream documents several fields as observed
//! but not understood (the modern RX "receiver mapping", request option
//! bits). Those are not guessed at here: a modern RX flow reports no
//! `channels`, and creation uses exactly the captured option word.
//!
//! Reference (public domain, ported with thanks): chris-ritsen/
//! network-audio-controller — `netaudio-core/src/{commands/flows.rs,
//! commands/multicast.rs, responses/flows.rs}`; captured test vectors from
//! its `responses/tests/flows.rs` and `tests/fixtures/`.

use std::net::{IpAddr, Ipv4Addr};

use super::subscription::wire::{self, cstr_at, expect, frame, r16, r32};
use super::subscription::{is_modern, malformed};
use super::{Page, ProtocolError, Request};
use crate::model::{Direction, Flow};

// ── Opcodes ────────────────────────────────────────────────────────────────
pub const OPCODE_TX_FLOWS: u16 = 0x2200;
pub const OPCODE_CREATE_TX_FLOW: u16 = 0x2201;
pub const OPCODE_DELETE_TX_FLOW: u16 = 0x2202;
pub const OPCODE_RX_FLOWS: u16 = 0x3200;
pub const OPCODE_TX_FLOWS_2809: u16 = 0x2600;
pub const OPCODE_CREATE_TX_FLOW_2809: u16 = 0x2601;
pub const OPCODE_DELETE_TX_FLOW_2809: u16 = 0x2602;
pub const OPCODE_RX_FLOW_STATUS_2809: u16 = 0x3600;

pub const FLOW_TYPE_MULTICAST: u16 = 0x0002;
pub const FLOW_TYPE_UNICAST: u16 = 0x0011;
/// Legacy flow pages hold 16 slots (the captured capacity).
pub const FLOWS_PER_PAGE: u16 = 16;
/// Options word of the captured, device-accepted 2.8.9 allocation request.
pub const CREATE_OPTIONS_2809: u16 = 0x0001;
/// Media-local flow id of every captured 2.8.9 allocation.
pub const CREATE_MEDIA_LOCAL_ID_2809: u16 = 2;

const HEADER: usize = 10;
const MEDIA_TYPE_AUDIO: u16 = 3;
const MEDIA_TYPE_VIDEO: u16 = 4;
const LEGACY_FLOW_FIXED: usize = 16;
const MAX_MODERN_FLOW_PACKET: usize = 1400;

fn legacy_flow_ids() -> [(u16, u16); 2] {
    [(super::PROTOCOL_ARC_2729, OPCODE_TX_FLOWS), (super::PROTOCOL_ARC_2801, OPCODE_TX_FLOWS)]
}

fn page_start(page: u16) -> u16 {
    page.saturating_mul(FLOWS_PER_PAGE).saturating_add(1)
}

/// `0000 | 0001 <start> 0000` — the legacy flow query body, from flow
/// `start` (1-based).
fn legacy_query(opcode: u16, txn: u16, start: u16) -> Request {
    let mut body = [0u8; 8];
    body[3] = 0x01;
    body[4..6].copy_from_slice(&start.max(1).to_be_bytes());
    frame(super::PROTOCOL_ARC_2729, txn, opcode, &body)
}

/// Legacy TX flow page `page` (flow `page*16+1` first) — 0x2729 / 0x2200.
/// Devices hold at most 32 flows, so pages 0 and 1 are the useful ones.
pub fn request_tx_flows(txn: u16, page: u16) -> Request {
    legacy_query(OPCODE_TX_FLOWS, txn, page_start(page))
}

/// Legacy RX flow page `page` — 0x2729 / 0x3200.
pub fn request_rx_flows(txn: u16, page: u16) -> Request {
    legacy_query(OPCODE_RX_FLOWS, txn, page_start(page))
}

/// Legacy TX flows from flow `start` (1-based). Upstream pages by "highest
/// flow id seen + 1", not by fixed windows, so the caller needs any start.
pub fn request_tx_flows_from(txn: u16, start: u16) -> Request {
    legacy_query(OPCODE_TX_FLOWS, txn, start)
}

/// Legacy RX flows from flow `start` (1-based).
pub fn request_rx_flows_from(txn: u16, start: u16) -> Request {
    legacy_query(OPCODE_RX_FLOWS, txn, start)
}

// ── Which generation a device speaks ──────────────────────────────────────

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
            FlowGeneration::Legacy => super::PROTOCOL_ARC_2729,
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
            (None, Some(true)) => FlowGeneration::Modern(super::PROTOCOL_ARC_2809),
            _ => FlowGeneration::Legacy,
        }
    }

    /// `self` first, then the other families, each once — the fallback order
    /// when the first choice is refused.
    pub fn with_fallbacks(self) -> Vec<FlowGeneration> {
        let mut out = vec![self];
        for g in [
            FlowGeneration::Legacy,
            FlowGeneration::Modern(super::PROTOCOL_ARC_2809),
            FlowGeneration::Modern(super::PROTOCOL_ARC_280F),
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

/// Modern TX flow status (0x2600). Upstream verified only the first page.
pub fn request_tx_flows_2809(protocol_id: u16, txn: u16) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) {
        return Err(malformed("modern flow queries need ARC 0x2809 or 0x280F"));
    }
    let mut body = [0u8; 26];
    body[8..14].copy_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x01]);
    Ok(frame(protocol_id, txn, OPCODE_TX_FLOWS_2809, &body))
}

/// Modern RX flow status (0x3600) from flow `start` (1-based).
pub fn request_rx_flows_2809(protocol_id: u16, txn: u16, start: u16) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) || start == 0 {
        return Err(malformed("modern rx flow queries need ARC 0x2809/0x280F and start >= 1"));
    }
    let mut body = [0u8; 26];
    body[8..10].copy_from_slice(&1u16.to_be_bytes());
    body[10..12].copy_from_slice(&start.to_be_bytes());
    if protocol_id == super::PROTOCOL_ARC_2809 {
        body[20..26].copy_from_slice(&[0x83, 0x02, 0x83, 0x06, 0x03, 0x10]);
    }
    Ok(frame(protocol_id, txn, OPCODE_RX_FLOW_STATUS_2809, &body))
}

/// `08 02 port ipv4` (8 bytes) or `04 02 port` (4 bytes) at `at`.
fn endpoint(b: &[u8], at: usize) -> Option<(Option<IpAddr>, u16)> {
    let len = *b.get(at)?;
    if b.get(at + 1) != Some(&2) {
        return None;
    }
    let port = r16(b, at + 2)?;
    match len {
        8 => {
            let ip = b.get(at + 4..at + 8)?;
            Some((Some(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]))), port))
        }
        4 => Some((None, port)),
        _ => None,
    }
}

// ── TX flows ───────────────────────────────────────────────────────────────

/// Parse TX flows — legacy (0x2729/0x2801 · 0x2200) or modern
/// (0x2809/0x280F · 0x2600), whichever the reply is.
pub fn parse_tx_flows(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = wire::envelope(bytes)?;
    if is_modern(env.protocol_id) && env.opcode == OPCODE_TX_FLOWS_2809 {
        return parse_tx_flows_2809(bytes);
    }
    let env = expect(bytes, &legacy_flow_ids())?;
    let more = env.result_code == super::RESULT_MORE_PAGES;
    let body = env.body;
    let offsets = legacy_record_offsets(body, true)?;
    let mut flows: Vec<Flow> = Vec::with_capacity(offsets.len());
    for (i, at) in offsets.iter().copied().enumerate() {
        let end = offsets.get(i + 1).copied().unwrap_or(body.len());
        let flow = legacy_tx_record(body, at, end)?;
        if !(1..=32).contains(&flow.id) || flows.iter().any(|f| f.id == flow.id) {
            return Err(malformed("tx flow id out of range or repeated"));
        }
        flows.push(flow);
    }
    Ok(Page { items: flows, more })
}

/// Legacy pages: `max`, `count`, `max` absolute pointers (0 = empty slot),
/// records after the table. Returns body-relative record offsets.
fn legacy_record_offsets(body: &[u8], ascending: bool) -> Result<Vec<usize>, ProtocolError> {
    let (max, count) = match body {
        [m, c, ..] => (usize::from(*m), usize::from(*c)),
        _ => return Err(ProtocolError::Truncated { needed: HEADER + 2, got: HEADER + body.len() }),
    };
    if !(1..=32).contains(&max) || count > max {
        return Err(malformed("flow page count exceeds its capacity"));
    }
    let records_start = 2 + 2 * max;
    if body.len() < records_start {
        return Err(ProtocolError::Truncated { needed: HEADER + records_start, got: HEADER + body.len() });
    }
    let mut offsets: Vec<usize> = Vec::with_capacity(count);
    for i in 0..max {
        let p = usize::from(r16(body, 2 + 2 * i).unwrap_or(0));
        if p == 0 {
            continue;
        }
        let at = p.checked_sub(HEADER).ok_or_else(|| malformed("flow record pointer inside the header"))?;
        let bad_order = if ascending { offsets.last().is_some_and(|l| at <= *l) } else { offsets.contains(&at) };
        if at < records_start || at >= body.len() || bad_order {
            return Err(malformed("flow record pointer out of range"));
        }
        offsets.push(at);
    }
    if offsets.len() != count {
        return Err(malformed("flow page count disagrees with its pointers"));
    }
    Ok(offsets)
}

/// Legacy TX record: id, type, rate u32, encoding u32, endpoint-pointer
/// count, channel count, endpoint pointers, channel list (0 = empty slot).
fn legacy_tx_record(body: &[u8], at: usize, end: usize) -> Result<Flow, ProtocolError> {
    if at + LEGACY_FLOW_FIXED > end {
        return Err(malformed("tx flow record shorter than its fixed part"));
    }
    let f16 = |o: usize| r16(body, at + o).unwrap_or(0); // in bounds: checked above
    let id = f16(0);
    let kind = f16(2);
    let rate = r32(body, at + 4).unwrap_or(0);
    let encoding = r32(body, at + 8).unwrap_or(0);
    let pointer_words = usize::from(f16(12));
    let count = usize::from(f16(14));
    if count == 0 {
        return Err(malformed("tx flow with no channels"));
    }
    let channels_at = at + LEGACY_FLOW_FIXED + 2 * pointer_words;
    let channels_end = channels_at + 2 * count;
    if channels_end > end {
        return Err(malformed("tx flow channel list overruns its record"));
    }
    let multicast = match kind {
        FLOW_TYPE_MULTICAST => true,
        FLOW_TYPE_UNICAST => false,
        _ => return Err(malformed("unknown legacy flow type")),
    };
    let mut channels = Vec::new();
    if multicast {
        for i in 0..count {
            let c = r16(body, channels_at + 2 * i).unwrap_or(0);
            if c != 0 && channels.contains(&c) {
                return Err(malformed("tx flow names a channel twice"));
            }
            channels.push(c);
        }
    }
    // The endpoint pointers name `08 02 port ip` descriptors (captured:
    // 239.255.69.103:4321); advisory, so a bad one is simply not an address.
    let (address, port) = (0..pointer_words)
        .filter_map(|i| {
            let p = usize::from(r16(body, at + LEGACY_FLOW_FIXED + 2 * i)?).checked_sub(HEADER)?;
            (p >= at && p + 8 <= end).then(|| endpoint(body, p)).flatten()
        })
        .next()
        .map_or((None, None), |(a, p)| (a, Some(p)));
    Ok(Flow {
        id,
        direction: Direction::Tx,
        multicast,
        address,
        port,
        channels,
        sample_rate: (rate != 0).then_some(rate),
        encoding: u8::try_from(encoding).ok().filter(|e| *e != 0),
        latency_us: None,
        peer: None,
    })
}

/// Modern TX flow status (0x2600): capacity + count, pointer table at 18,
/// then SEGMENTED records — each segment starts `[words to next, words to
/// end]`, a zero second byte ends the record.
fn parse_tx_flows_2809(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = expect(bytes, &[(super::PROTOCOL_ARC_2809, OPCODE_TX_FLOWS_2809), (super::PROTOCOL_ARC_280F, OPCODE_TX_FLOWS_2809)])?;
    let more = env.result_code == super::RESULT_MORE_PAGES;
    if env.body.len() < 12 {
        return Err(ProtocolError::Truncated { needed: HEADER + 12, got: bytes.len() });
    }
    let (max, count) = super::subscription::modern_counts(bytes)?;
    if !(1..=32).contains(&max) || count > max {
        return Err(malformed("flow status count exceeds its capacity"));
    }
    let pointers = wire::pointer_table(bytes, 18, count)?;
    let mut flows: Vec<Flow> = Vec::with_capacity(pointers.len());
    let mut ranges = Vec::with_capacity(pointers.len());
    for ptr in pointers {
        let at = usize::from(ptr);
        let geometry = Segments::walk(bytes, at)?;
        let flow = modern_tx_record(bytes, at, &geometry)?;
        if flow.id > u16::from(max) || flows.iter().any(|f| f.id == flow.id) {
            return Err(malformed("tx flow id out of range or repeated"));
        }
        ranges.push((at, geometry.end));
        flows.push(flow);
    }
    wire::no_overlap(ranges)?;
    Ok(Page { items: flows, more })
}

/// The segment starts of one modern record, and where it ends.
struct Segments {
    starts: Vec<usize>,
    end: usize,
}

impl Segments {
    fn walk(b: &[u8], at: usize) -> Result<Self, ProtocolError> {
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

    fn bounds(&self, i: usize) -> Option<(usize, usize)> {
        Some((*self.starts.get(i)?, self.starts.get(i + 1).copied().unwrap_or(self.end)))
    }

    /// u16 at `off` within segment `i`, only if it fits inside the segment.
    fn u16(&self, b: &[u8], i: usize, off: usize) -> Option<u16> {
        let (start, end) = self.bounds(i)?;
        (start + off + 2 <= end).then(|| r16(b, start + off)).flatten()
    }

    /// The one segment shaped `[n, n+2] count ids… trailer`: the channel
    /// slots. Two such segments is ambiguous → error; none → no channels.
    fn slots(&self, b: &[u8]) -> Result<Vec<u16>, ProtocolError> {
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
            found = Some((0..usize::from(count)).map(|k| r16(b, start + 4 + 2 * k).unwrap_or(0)).collect());
        }
        Ok(found.unwrap_or_default())
    }
}

fn modern_tx_record(b: &[u8], at: usize, g: &Segments) -> Result<Flow, ProtocolError> {
    let field = |seg: usize, off: usize| g.u16(b, seg, off).ok_or_else(|| malformed("flow segment too short"));
    let id = field(0, 2)?;
    let media = field(0, 6)?;
    if id == 0 || media == 0 || field(0, 8)? == 0 {
        return Err(malformed("flow record has no identity"));
    }
    let kind = field(0, 14)?;
    let name_ptr = field(0, 20)?;
    cstr_at(b, name_ptr, 0)?; // the flow's name must be readable, as upstream demands
    let format_at = usize::from(field(0, 22)?);
    let format_size = match media {
        MEDIA_TYPE_AUDIO => 8,
        MEDIA_TYPE_VIDEO => 16,
        _ => return Err(malformed("unknown flow media type")),
    };
    if format_at + format_size > at || format_at + format_size > b.len() {
        return Err(malformed("flow format pointer out of range"));
    }
    let (sample_rate, encoding) = if media == MEDIA_TYPE_AUDIO {
        let rate = r32(b, format_at).unwrap_or(0);
        let enc = r32(b, format_at + 4).unwrap_or(0);
        if rate == 0 || enc == 0 {
            return Err(malformed("audio flow without a format"));
        }
        (Some(rate), u8::try_from(enc).ok())
    } else {
        (None, None)
    };
    let peer_ptr = field(1, 4)?;
    let peer = if peer_ptr == 0 { None } else { Some(cstr_at(b, peer_ptr, 0)?) };
    let endpoint_at = usize::from(field(2, 4)?);
    if endpoint_at + 8 > b.len() {
        return Err(malformed("flow endpoint pointer out of range"));
    }
    let (address, port) = endpoint(b, endpoint_at).map_or((None, None), |(a, p)| (a, Some(p)));
    let channels = if media == MEDIA_TYPE_AUDIO { g.slots(b)? } else { Vec::new() };
    Ok(Flow {
        id,
        direction: Direction::Tx,
        multicast: kind == FLOW_TYPE_MULTICAST || address.is_some_and(|a| a.is_multicast()),
        address,
        port,
        channels,
        sample_rate,
        encoding,
        latency_us: None,
        peer,
    })
}

// ── RX flows ───────────────────────────────────────────────────────────────

/// Parse RX flows — legacy (0x2729 · 0x3200) or modern (0x2809/0x280F ·
/// 0x3600). Legacy `channels` are the local receive channels per flow slot
/// in slot order (0 = slot feeds nothing; a slot feeding several channels
/// contributes each). Modern RX flows leave `channels` empty — upstream
/// has not decoded the modern receiver mapping.
pub fn parse_rx_flows(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = wire::envelope(bytes)?;
    if is_modern(env.protocol_id) && env.opcode == OPCODE_RX_FLOW_STATUS_2809 {
        return parse_rx_flows_2809(bytes);
    }
    let env = expect(bytes, &[(super::PROTOCOL_ARC_2729, OPCODE_RX_FLOWS)])?;
    let more = env.result_code == super::RESULT_MORE_PAGES;
    let body = env.body;
    let offsets = legacy_record_offsets(body, false)?;
    let mut flows: Vec<Flow> = Vec::with_capacity(offsets.len());
    for at in offsets.iter().copied() {
        let end = offsets.iter().copied().filter(|o| *o > at).min().unwrap_or(body.len());
        let flow = legacy_rx_record(body, at, end)?;
        if !(1..=32).contains(&flow.id) || flows.iter().any(|f| f.id == flow.id) {
            return Err(malformed("rx flow id out of range or repeated"));
        }
        flows.push(flow);
    }
    flows.sort_by_key(|f| f.id);
    Ok(Page { items: flows, more })
}

/// Legacy RX record: id, flags, rate u32, encoding u32, endpoint count,
/// slot count, bitmap words, then pointers (endpoints…, slot bitmaps…,
/// status) into the record's own data area.
fn legacy_rx_record(body: &[u8], at: usize, end: usize) -> Result<Flow, ProtocolError> {
    if at + 18 > end {
        return Err(malformed("rx flow record shorter than its fixed part"));
    }
    let f16 = |o: usize| r16(body, at + o).unwrap_or(0); // in bounds: checked above
    if f16(2) & 0x4000 != 0 {
        return Err(malformed("unsupported rx flow form"));
    }
    let (endpoints, slots, words) = (usize::from(f16(12)), usize::from(f16(14)), usize::from(f16(16)));
    if endpoints == 0 || slots == 0 || words == 0 {
        return Err(malformed("rx flow with no endpoints, slots or bitmap"));
    }
    let table = at + 18;
    let data = table + 2 * (endpoints + slots + 1);
    if data > end {
        return Err(malformed("rx flow pointer table overruns its record"));
    }
    let target = |index: usize, size: usize| -> Result<(usize, usize), ProtocolError> {
        let p = usize::from(r16(body, table + 2 * index).unwrap_or(0));
        let off = p.checked_sub(HEADER).filter(|o| *o >= data && o + size <= end);
        off.map(|o| (o, o + size)).ok_or_else(|| malformed("rx flow pointer out of range"))
    };
    let mut ranges = Vec::new();
    let mut address = None;
    let mut port = None;
    for i in 0..endpoints {
        let (o, _) = target(i, 4)?;
        let size = usize::from(body[o]); // o < end <= body.len()
        let range = target(i, size)?;
        let (a, p) = endpoint(body, o).ok_or_else(|| malformed("rx flow endpoint descriptor malformed"))?;
        if port.is_none() {
            (address, port) = (a, Some(p));
        }
        ranges.push(range);
    }
    let mut channels = Vec::new();
    for s in 0..slots {
        let (o, e) = target(endpoints + s, 2 * words)?;
        let before = channels.len();
        for (w, pair) in body[o..e].chunks_exact(2).enumerate() {
            let word = u16::from_be_bytes([pair[0], pair[1]]);
            for bit in 0..16 {
                if word & (1 << bit) != 0 {
                    channels.push(u16::try_from(w * 16 + bit + 1).map_err(|_| malformed("rx bitmap too large"))?);
                }
            }
        }
        if channels.len() == before {
            channels.push(0);
        }
        ranges.push((o, e));
    }
    let (status, status_end) = target(endpoints + slots, 16)?;
    ranges.push((status, status_end));
    wire::no_overlap(ranges)?;
    let latency_ns = r32(body, status + 8).unwrap_or(0);
    let rate = r32(body, at + 4).unwrap_or(0);
    Ok(Flow {
        id: f16(0),
        direction: Direction::Rx,
        multicast: address.is_some_and(|a: IpAddr| a.is_multicast()),
        address,
        port,
        channels,
        sample_rate: (rate != 0).then_some(rate),
        encoding: r32(body, at + 8).and_then(|e| u8::try_from(e).ok()).filter(|e| *e != 0),
        latency_us: (latency_ns != 0).then_some(latency_ns / 1000),
        peer: None,
    })
}

/// Modern RX flow status (0x3600): fixed records, 0x1422 (84 B, 0x2809) or
/// 0x1626 (92 B, 0x280F), endpoint descriptor inline.
fn parse_rx_flows_2809(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = expect(bytes, &[(super::PROTOCOL_ARC_2809, OPCODE_RX_FLOW_STATUS_2809), (super::PROTOCOL_ARC_280F, OPCODE_RX_FLOW_STATUS_2809)])?;
    let more = env.result_code == super::RESULT_MORE_PAGES;
    let (max, count) = super::subscription::modern_counts(bytes)?;
    if !(1..=32).contains(&max) || count > max || (count == 0 && more) {
        return Err(malformed("rx flow status count exceeds its capacity"));
    }
    let (size, kind, mapping_off, endpoint_off) = if env.protocol_id == super::PROTOCOL_ARC_2809 {
        (84, 0x1422, 54, 68)
    } else {
        (92, 0x1626, 58, 76)
    };
    let pointers = wire::pointer_table(bytes, 18, count)?;
    let min = 18 + 2 * usize::from(count);
    let mut flows: Vec<Flow> = Vec::with_capacity(pointers.len());
    let mut ranges = Vec::with_capacity(pointers.len());
    for ptr in pointers {
        let at = usize::from(ptr);
        let end = at + size;
        if end > bytes.len() {
            return Err(ProtocolError::Truncated { needed: end, got: bytes.len() });
        }
        let f16 = |o: usize| r16(bytes, at + o).unwrap_or(0); // in bounds: end checked
        let id = f16(2);
        let media = f16(6);
        if f16(0) != kind || id == 0 || f16(8) == 0 || f16(mapping_off - 2) == 0 || !matches!(media, MEDIA_TYPE_AUDIO | MEDIA_TYPE_VIDEO) {
            return Err(malformed("rx flow status record malformed"));
        }
        if id > u16::from(max) || flows.iter().any(|f| f.id == id) {
            return Err(malformed("rx flow id out of range or repeated"));
        }
        cstr_at(bytes, f16(20), min)?;
        let format_at = usize::from(f16(22));
        let format_size = if media == MEDIA_TYPE_AUDIO { 8 } else { 16 };
        if format_at < min || format_at + format_size > at {
            return Err(malformed("rx flow format pointer out of range"));
        }
        let mapping_at = usize::from(f16(mapping_off));
        if mapping_at < min || mapping_at + 8 > bytes.len() {
            return Err(malformed("rx flow mapping pointer out of range"));
        }
        let (sample_rate, encoding, latency_us) = if media == MEDIA_TYPE_AUDIO {
            let rate = r32(bytes, format_at).unwrap_or(0);
            let enc = r32(bytes, format_at + 4).unwrap_or(0);
            if rate == 0 || enc == 0 {
                return Err(malformed("audio flow without a format"));
            }
            (Some(rate), u8::try_from(enc).ok(), r32(bytes, at + 24).map(|ns| ns / 1000))
        } else {
            (None, None, None)
        };
        let (address, port) = endpoint(bytes, at + endpoint_off).map_or((None, None), |(a, p)| (a, Some(p)));
        ranges.push((at, end));
        flows.push(Flow {
            id,
            direction: Direction::Rx,
            multicast: f16(14) == FLOW_TYPE_MULTICAST || address.is_some_and(|a| a.is_multicast()),
            address,
            port,
            channels: Vec::new(),
            sample_rate,
            encoding,
            latency_us,
            peer: None,
        });
    }
    wire::no_overlap(ranges)?;
    Ok(Page { items: flows, more })
}

// ── Create / delete ────────────────────────────────────────────────────────

fn validate_channels(channels: &[u16]) -> Result<(), ProtocolError> {
    if channels.is_empty() || channels.contains(&0) {
        return Err(malformed("a flow needs one or more nonzero channels"));
    }
    for (i, c) in channels.iter().enumerate() {
        if channels[..i].contains(c) {
            return Err(malformed("a flow names each channel once"));
        }
    }
    Ok(())
}

/// Create a native multicast TX flow carrying `channels` (in slot order);
/// the DEVICE allocates the flow id (0x2809 / 0x2601, captured Dante
/// Controller form, options 0x0001, media-local id 2). Read the id back with
/// `parse_create_multicast_flow`, then re-read the TX flows.
pub fn request_create_multicast_flow(txn: u16, channels: &[u16]) -> Result<Request, ProtocolError> {
    request_create_multicast_flow_2809(txn, channels, CREATE_OPTIONS_2809, CREATE_MEDIA_LOCAL_ID_2809)
}

/// The 2.8.9 allocation with explicit options word (0, 0x0001 or 0x0071 —
/// the ones seen succeed) and media-local id. Port of upstream
/// `build_create_multicast_flow_2809`, native transport, no name.
pub fn request_create_multicast_flow_2809(
    txn: u16,
    channels: &[u16],
    options: u16,
    media_local_id: u16,
) -> Result<Request, ProtocolError> {
    if ![0, 0x0001, 0x0071].contains(&options) {
        return Err(malformed("unverified flow request options word"));
    }
    if media_local_id == 0 {
        return Err(malformed("media-local flow id must be nonzero"));
    }
    validate_channels(channels)?;
    let n = channels.len();
    let record_words = 41 + n;
    let record_len = 82 + 2 * n;
    if record_words > 127 || 20 + record_len > MAX_MODERN_FLOW_PACKET {
        return Err(malformed("too many channels for one flow"));
    }
    let mut body = Vec::with_capacity(12 + record_len);
    body.extend_from_slice(&[0, 0]); // reserved word
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&options.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&0x0101u16.to_be_bytes());
    body.extend_from_slice(&0x0014u16.to_be_bytes()); // record pointer
    let start = body.len();
    body.resize(start + record_len, 0);
    let r = &mut body[start..];
    r[0..2].copy_from_slice(&[22, record_words as u8]);
    r[6..8].copy_from_slice(&MEDIA_TYPE_AUDIO.to_be_bytes());
    r[8..10].copy_from_slice(&media_local_id.to_be_bytes());
    r[12..16].copy_from_slice(&2u32.to_be_bytes()); // native multicast flags
    r[44..46].copy_from_slice(&[10, (19 + n) as u8]);
    r[52..54].copy_from_slice(&1u16.to_be_bytes()); // native transport
    r[64..66].copy_from_slice(&[4, (9 + n) as u8]);
    r[72..74].copy_from_slice(&[(3 + n) as u8, (5 + n) as u8]);
    r[74..76].copy_from_slice(&(n as u16).to_be_bytes());
    for (i, c) in channels.iter().enumerate() {
        r[76 + 2 * i..78 + 2 * i].copy_from_slice(&c.to_be_bytes());
    }
    let five = 78 + 2 * n;
    r[five..five + 2].copy_from_slice(&[2, 0]); // frames per packet 0 = default
    Ok(frame(super::PROTOCOL_ARC_2809, txn, OPCODE_CREATE_TX_FLOW_2809, &body))
}

/// Legacy multicast flow creation in a caller-chosen `slot` (1–32) on the
/// 0x2729/0x2801 flow protocol. Port of upstream `build_create_tx_flow`.
pub fn request_create_multicast_flow_legacy(protocol_id: u16, txn: u16, slot: u16, channels: &[u16]) -> Result<Request, ProtocolError> {
    if protocol_id != super::PROTOCOL_ARC_2729 && protocol_id != super::PROTOCOL_ARC_2801 {
        return Err(malformed("legacy flow creation needs 0x2729 or 0x2801"));
    }
    if !(1..=32).contains(&slot) {
        return Err(malformed("flow slot must be 1-32"));
    }
    validate_channels(channels)?;
    if 10 + 46 + 2 * channels.len() > usize::from(u16::MAX) {
        return Err(malformed("too many channels for one flow"));
    }
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&0x0101u16.to_be_bytes());
    body.extend_from_slice(&0x0010u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&slot.to_be_bytes());
    body.extend_from_slice(&FLOW_TYPE_MULTICAST.to_be_bytes());
    body.extend_from_slice(&[0; 10]);
    body.extend_from_slice(&(channels.len() as u16).to_be_bytes());
    for c in channels {
        body.extend_from_slice(&c.to_be_bytes());
    }
    let trailer = (10 + body.len() + 4) as u16;
    body.extend_from_slice(&trailer.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00, 0x0a, 0x00]);
    body.extend_from_slice(&[0; 14]);
    body.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    let mut with_reserved = vec![0, 0];
    with_reserved.extend_from_slice(&body);
    Ok(frame(protocol_id, txn, OPCODE_CREATE_TX_FLOW, &with_reserved))
}

/// Legacy delete of TX flow `flow_id` (0x2729 / 0x2202). Ids outside 1–32
/// are sent as asked; the device refuses them.
pub fn request_delete_flow(txn: u16, flow_id: u16) -> Request {
    let mut body = [0u8; 8];
    body[2..4].copy_from_slice(&1u16.to_be_bytes());
    body[6..8].copy_from_slice(&flow_id.to_be_bytes());
    frame(super::PROTOCOL_ARC_2729, txn, OPCODE_DELETE_TX_FLOW, &body)
}

/// Modern delete (0x2809 / 0x2602). Upstream verified the layout for flow
/// id 2 only (the id every captured allocation got), so others are refused.
pub fn request_delete_flow_2809(txn: u16, flow_id: u16) -> Result<Request, ProtocolError> {
    if flow_id != 2 {
        return Err(malformed("ARC 0x2809 delete is verified for flow 2 only"));
    }
    let mut body = [0u8; 26];
    body[8..10].copy_from_slice(&1u16.to_be_bytes());
    body[10..12].copy_from_slice(&3u16.to_be_bytes());
    body[14..16].copy_from_slice(&flow_id.to_be_bytes());
    Ok(frame(super::PROTOCOL_ARC_2809, txn, OPCODE_DELETE_TX_FLOW_2809, &body))
}

/// The device's answer to `request_create_multicast_flow`: the allocated
/// flow (id, channels). Rate/encoding may be absent — this is an
/// allocation acknowledgement, not an inventory; re-read the TX flows.
pub fn parse_create_multicast_flow(bytes: &[u8]) -> Result<Flow, ProtocolError> {
    let env = expect(bytes, &[(super::PROTOCOL_ARC_2809, OPCODE_CREATE_TX_FLOW_2809)])?;
    if env.result_code != super::RESULT_SUCCESS {
        return Err(ProtocolError::Rejected { code: env.result_code });
    }
    if r16(bytes, 16) != Some(0x0101) || r16(bytes, 18) != Some(32) {
        return Err(malformed("flow allocation reply has no record at 32"));
    }
    let g = Segments::walk(bytes, 32)?;
    if g.starts.len() != 5 || g.end + 2 != bytes.len() {
        return Err(malformed("flow allocation record has an unexpected shape"));
    }
    let field = |off: usize| g.u16(bytes, 0, off).ok_or_else(|| malformed("flow segment too short"));
    let id = field(2)?;
    if !(1..=32).contains(&id) || field(6)? != MEDIA_TYPE_AUDIO || field(8)? == 0 || field(14)? != FLOW_TYPE_MULTICAST {
        return Err(malformed("flow allocation is not an audio multicast flow"));
    }
    let channels = g.slots(bytes)?;
    if validate_channels(&channels).is_err() {
        return Err(malformed("flow allocation names no usable channels"));
    }
    let format_at = usize::from(field(22)?);
    let rate = r32(bytes, format_at).filter(|_| format_at + 8 <= 32).unwrap_or(0);
    let enc = r32(bytes, format_at + 4).filter(|_| format_at + 8 <= 32).unwrap_or(0);
    Ok(Flow {
        id,
        direction: Direction::Tx,
        multicast: true,
        address: None,
        port: None,
        channels,
        sample_rate: (rate != 0).then_some(rate),
        encoding: u8::try_from(enc).ok().filter(|e| *e != 0),
        latency_us: None,
        peer: None,
    })
}

// ── Simulator side: encoders ───────────────────────────────────────────────

/// Slots in the pointer table of a legacy page holding `n` records.
fn capacity_for(n: usize) -> usize {
    n.clamp(usize::from(FLOWS_PER_PAGE), 32)
}

/// BODY (after the 10-byte header) of a legacy TX flow page (0x2200) for
/// up to 32 `flows` — the layout `parse_tx_flows` reads, with one endpoint
/// descriptor when the flow has an IPv4 address.
pub fn encode_tx_flows_body(flows: &[Flow]) -> Vec<u8> {
    let flows = &flows[..flows.len().min(32)];
    let cap = capacity_for(flows.len());
    let mut records: Vec<Vec<u8>> = Vec::new();
    for f in flows {
        let channels: Vec<u16> = if f.channels.is_empty() { vec![0] } else { f.channels.clone() };
        let v4 = match f.address {
            Some(IpAddr::V4(a)) => Some(a),
            _ => None,
        };
        let mut r = Vec::new();
        r.extend_from_slice(&f.id.to_be_bytes());
        r.extend_from_slice(&(if f.multicast { FLOW_TYPE_MULTICAST } else { FLOW_TYPE_UNICAST }).to_be_bytes());
        r.extend_from_slice(&f.sample_rate.unwrap_or(48_000).to_be_bytes());
        r.extend_from_slice(&u32::from(f.encoding.unwrap_or(24)).to_be_bytes());
        r.extend_from_slice(&u16::from(v4.is_some()).to_be_bytes());
        r.extend_from_slice(&(channels.len() as u16).to_be_bytes());
        let pointer_at = r.len();
        if v4.is_some() {
            r.extend_from_slice(&[0, 0]); // patched once the record's place is known
        }
        for c in &channels {
            r.extend_from_slice(&c.to_be_bytes());
        }
        if let Some(a) = v4 {
            let descriptor = r.len();
            r.extend_from_slice(&[8, 2]);
            r.extend_from_slice(&f.port.unwrap_or(0).to_be_bytes());
            r.extend_from_slice(&a.octets());
            r[pointer_at..pointer_at + 2].copy_from_slice(&(descriptor as u16).to_be_bytes()); // relative for now
        }
        records.push(r);
    }
    assemble_legacy_page(cap, records, |r, at, has_v4| {
        if has_v4 {
            let rel = usize::from(u16::from_be_bytes([r[16], r[17]]));
            r[16..18].copy_from_slice(&((HEADER + at + rel) as u16).to_be_bytes());
        }
    }, flows.iter().map(|f| matches!(f.address, Some(IpAddr::V4(_)))).collect())
}

/// Lays records after a `cap`-slot pointer table and lets `fix` turn the
/// record-relative pointers into absolute ones.
fn assemble_legacy_page(cap: usize, mut records: Vec<Vec<u8>>, fix: impl Fn(&mut Vec<u8>, usize, bool), flags: Vec<bool>) -> Vec<u8> {
    let mut body = vec![cap as u8, records.len() as u8];
    let mut at = 2 + 2 * cap;
    let mut table = Vec::with_capacity(cap);
    for (r, flag) in records.iter_mut().zip(flags) {
        fix(r, at, flag);
        table.push((HEADER + at) as u16);
        at += r.len();
    }
    table.resize(cap, 0);
    for p in table {
        body.extend_from_slice(&p.to_be_bytes());
    }
    for r in records {
        body.extend_from_slice(&r);
    }
    body
}

/// BODY of a legacy RX flow page (0x3200): one endpoint per flow, one slot
/// per entry of `channels` (0 = unmapped slot), subscription status DYNAMIC
/// (unicast) or STATIC (multicast), latency from `latency_us` (default 1 ms).
pub fn encode_rx_flows_body(flows: &[Flow]) -> Vec<u8> {
    let flows = &flows[..flows.len().min(32)];
    let cap = capacity_for(flows.len());
    let mut records = Vec::new();
    for f in flows {
        let slots: Vec<u16> = if f.channels.is_empty() { vec![0] } else { f.channels.clone() };
        let top = slots.iter().copied().max().unwrap_or(0);
        let words = usize::from(top).div_ceil(16).max(8);
        let v4 = match f.address {
            Some(IpAddr::V4(a)) => Some(a),
            _ => None,
        };
        let mut r = Vec::new();
        r.extend_from_slice(&f.id.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&f.sample_rate.unwrap_or(48_000).to_be_bytes());
        r.extend_from_slice(&u32::from(f.encoding.unwrap_or(24)).to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&(slots.len() as u16).to_be_bytes());
        r.extend_from_slice(&(words as u16).to_be_bytes());
        let table = r.len();
        r.resize(table + 2 * (slots.len() + 2), 0);
        let mut targets = Vec::new();
        targets.push(r.len());
        match v4 {
            Some(a) => {
                r.extend_from_slice(&[8, 2]);
                r.extend_from_slice(&f.port.unwrap_or(0).to_be_bytes());
                r.extend_from_slice(&a.octets());
            }
            None => {
                r.extend_from_slice(&[4, 2]);
                r.extend_from_slice(&f.port.unwrap_or(0).to_be_bytes());
            }
        }
        for c in &slots {
            targets.push(r.len());
            let mut bitmap = vec![0u16; words];
            if *c != 0 {
                let i = usize::from(*c - 1);
                bitmap[i / 16] |= 1 << (i % 16);
            }
            for w in bitmap {
                r.extend_from_slice(&w.to_be_bytes());
            }
        }
        targets.push(r.len());
        r.extend_from_slice(&(if f.multicast { 0x000a_u16 } else { 0x0009 }).to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&0x0800u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&f.latency_us.unwrap_or(1000).saturating_mul(1000).to_be_bytes());
        r.extend_from_slice(&[0, 0, 0, 0]); // transport 0, no external identity
        for (i, t) in targets.iter().enumerate() {
            r[table + 2 * i..table + 2 * i + 2].copy_from_slice(&(*t as u16).to_be_bytes()); // relative
        }
        records.push((r, table, targets.len()));
    }
    let n = records.len();
    let (records, meta): (Vec<Vec<u8>>, Vec<(usize, usize)>) = records.into_iter().map(|(r, t, k)| (r, (t, k))).unzip();
    let mut body = vec![cap as u8, n as u8];
    let mut at = 2 + 2 * cap;
    let mut table_ptrs = Vec::new();
    let mut fixed = Vec::new();
    for (mut r, (table, k)) in records.into_iter().zip(meta) {
        for i in 0..k {
            let rel = usize::from(u16::from_be_bytes([r[table + 2 * i], r[table + 2 * i + 1]]));
            r[table + 2 * i..table + 2 * i + 2].copy_from_slice(&((HEADER + at + rel) as u16).to_be_bytes());
        }
        table_ptrs.push((HEADER + at) as u16);
        at += r.len();
        fixed.push(r);
    }
    table_ptrs.resize(cap, 0);
    for p in table_ptrs {
        body.extend_from_slice(&p.to_be_bytes());
    }
    for r in fixed {
        body.extend_from_slice(&r);
    }
    body
}

/// Whole legacy TX flow reply (0x2729 / 0x2200).
pub fn encode_tx_flows_reply(txn: u16, flows: &[Flow], more: bool) -> Vec<u8> {
    let result = if more { super::RESULT_MORE_PAGES } else { super::RESULT_SUCCESS };
    wire::reply(super::PROTOCOL_ARC_2729, txn, OPCODE_TX_FLOWS, result, &encode_tx_flows_body(flows))
}

/// Whole legacy RX flow reply (0x2729 / 0x3200).
pub fn encode_rx_flows_reply(txn: u16, flows: &[Flow], more: bool) -> Vec<u8> {
    let result = if more { super::RESULT_MORE_PAGES } else { super::RESULT_SUCCESS };
    wire::reply(super::PROTOCOL_ARC_2729, txn, OPCODE_RX_FLOWS, result, &encode_rx_flows_body(flows))
}

/// Decode a create request (legacy 0x2201 or modern 0x2601) into the
/// channels it asks for — what a virtual device needs to allocate a flow.
pub fn parse_create_multicast_flow_request(bytes: &[u8]) -> Result<Vec<u16>, ProtocolError> {
    let (Some(protocol_id), Some(len), Some(opcode)) = (r16(bytes, 0), r16(bytes, 2), r16(bytes, 6)) else {
        return Err(ProtocolError::Truncated { needed: 8, got: bytes.len() });
    };
    if usize::from(len) != bytes.len() {
        return Err(ProtocolError::BadLength);
    }
    let (count_at, list_at) = match (protocol_id, opcode) {
        (super::PROTOCOL_ARC_2809, OPCODE_CREATE_TX_FLOW_2809) => (20 + 74, 20 + 76),
        (super::PROTOCOL_ARC_2729 | super::PROTOCOL_ARC_2801, OPCODE_CREATE_TX_FLOW) => (30, 32),
        _ => return Err(ProtocolError::Unexpected { protocol_id, opcode }),
    };
    let count = usize::from(r16(bytes, count_at).ok_or(ProtocolError::Truncated { needed: count_at + 2, got: bytes.len() })?);
    let channels: Vec<u16> = (0..count)
        .map(|i| r16(bytes, list_at + 2 * i).ok_or(ProtocolError::Truncated { needed: list_at + 2 * i + 2, got: bytes.len() }))
        .collect::<Result<_, _>>()?;
    validate_channels(&channels)?;
    Ok(channels)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Captured legacy RX flow page (shipping controller, 4 flows).
    const RX_FLOWS: &str = "2729017c033a320000011004002c008000d40128000000000000000000000000000000000000000000000000000100010000bb80000000180001000200080068\
         0046005600700000001000000000000000000000000000000020000000000000000000000000000008023813c0a8016c0009000108000000000f424000000000\
         000200010000bb800000001800010002000800bc009a00aa00c40000000100000000000000000000000000000002000000000000000000000000000008023803\
         c0a8016c0009000108000000000f424000000000000300010000bb8000000018000100020008011000ee00fe0118400000000000000000000000000000008000\
         0000000000000000000000000000000008023829c0a8016c0009000108000000001e848000000000000500010000bb8000000018000100020008016401420152\
         016c04000000000000000000000000000000080000000000000000000000000000000000080210e1efffff38000a000008000000000f424000000000";

    #[test]
    fn legacy_rx_flows_from_capture() {
        let page = parse_rx_flows(&hex(RX_FLOWS)).unwrap();
        assert!(!page.more);
        assert_eq!(page.items.iter().map(|f| f.id).collect::<Vec<_>>(), vec![1, 2, 3, 5]);
        let first = &page.items[0];
        assert_eq!(first.direction, Direction::Rx);
        assert!(!first.multicast);
        assert_eq!(first.address, Some("192.168.1.108".parse().unwrap()));
        assert_eq!(first.port, Some(0x3813));
        assert_eq!(first.channels, vec![21, 22]);
        assert_eq!(first.sample_rate, Some(48_000));
        assert_eq!(first.encoding, Some(24));
        assert_eq!(first.latency_us, Some(1000));
        assert_eq!(page.items[2].latency_us, Some(2000));
        assert_eq!(page.items[2].channels, vec![15, 16]);
        let multicast = &page.items[3];
        assert!(multicast.multicast);
        assert_eq!(multicast.address, Some("239.255.255.56".parse().unwrap()));
        assert_eq!(multicast.port, Some(0x10e1));
        assert_eq!(multicast.channels, vec![11, 12]);
    }

    #[test]
    fn legacy_rx_flows_reject_bad_pointers_and_truncation() {
        let good = hex(RX_FLOWS);
        for p in [0u16, 43, u16::MAX] {
            let mut b = good.clone();
            b[12..14].copy_from_slice(&p.to_be_bytes());
            assert!(parse_rx_flows(&b).is_err(), "{p}");
        }
        for len in 0..good.len() {
            assert!(parse_rx_flows(&good[..len]).is_err());
        }
        for at in 10..good.len() {
            for v in [0x00, 0x40, 0xff] {
                let mut b = good.clone();
                b[at] = v;
                let _ = parse_rx_flows(&b);
            }
        }
    }

    /// Upstream's synthetic legacy TX page (unicast #1, multicast #17 → 1,2).
    fn tx_flow_page() -> Vec<u8> {
        let mut body = vec![0x10, 0x02];
        body.extend_from_slice(&44u16.to_be_bytes());
        body.extend_from_slice(&112u16.to_be_bytes());
        body.extend(std::iter::repeat_n(0, 28));
        let mut uni = vec![0u8; 68];
        uni[0..2].copy_from_slice(&1u16.to_be_bytes());
        uni[2..4].copy_from_slice(&FLOW_TYPE_UNICAST.to_be_bytes());
        uni[4..8].copy_from_slice(&48_000u32.to_be_bytes());
        uni[8..12].copy_from_slice(&24u32.to_be_bytes());
        uni[12..14].copy_from_slice(&1u16.to_be_bytes());
        uni[14..16].copy_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&uni);
        let mut multi = vec![0u8; 64];
        multi[0..2].copy_from_slice(&17u16.to_be_bytes());
        multi[2..4].copy_from_slice(&FLOW_TYPE_MULTICAST.to_be_bytes());
        multi[4..8].copy_from_slice(&48_000u32.to_be_bytes());
        multi[8..12].copy_from_slice(&24u32.to_be_bytes());
        multi[12..14].copy_from_slice(&2u16.to_be_bytes());
        multi[14..16].copy_from_slice(&2u16.to_be_bytes());
        multi[20..22].copy_from_slice(&1u16.to_be_bytes());
        multi[22..24].copy_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&multi);
        wire::reply(PROTOCOL_ARC_2729, 0, OPCODE_TX_FLOWS, 1, &body)
    }

    #[test]
    fn legacy_tx_flows_upstream_vectors() {
        let page = parse_tx_flows(&tx_flow_page()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.items[0].multicast && page.items[0].channels.is_empty());
        let m = &page.items[1];
        assert_eq!((m.id, m.multicast, m.sample_rate, m.encoding), (17, true, Some(48_000), Some(24)));
        assert_eq!(m.channels, vec![1, 2]);
        // 2801 + more-pages is fine; a 2809/0x2600 stamp is the modern parser's.
        let mut b = tx_flow_page();
        b[0..2].copy_from_slice(&PROTOCOL_ARC_2801.to_be_bytes());
        b[8..10].copy_from_slice(&0x8112u16.to_be_bytes());
        let p = parse_tx_flows(&b).unwrap();
        assert!(p.more && p.items.len() == 2);
        b[0..2].copy_from_slice(&PROTOCOL_ARC_2809.to_be_bytes());
        b[6..8].copy_from_slice(&OPCODE_TX_FLOWS_2809.to_be_bytes());
        assert!(parse_tx_flows(&b).is_err());
        let mut rejected = tx_flow_page();
        rejected[8..10].copy_from_slice(&0x0022u16.to_be_bytes());
        assert_eq!(parse_tx_flows(&rejected), Err(ProtocolError::Rejected { code: 0x22 }));
    }

    #[test]
    fn legacy_tx_flow_zero_placeholders_and_endpoint() {
        let b = hex("2729006f286c220000011001002c000000000000000000000000000000000000000000000000000000000000002000020002ee0000000018000100080050001000000000000000000000000000000058080210e1efff45670a000001000000000010006c000f424000000000333200");
        let f = &parse_tx_flows(&b).unwrap().items[0];
        assert_eq!(f.id, 32);
        assert_eq!(f.sample_rate, Some(192_000));
        assert_eq!(f.channels, vec![16, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(f.address, Some("239.255.69.103".parse().unwrap()));
        assert_eq!(f.port, Some(0x10e1));
        let mut dup = b.clone();
        dup[64..66].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_tx_flows(&dup).is_err());
        for len in 0..b.len() {
            assert!(parse_tx_flows(&b[..len]).is_err());
        }
    }

    const TX_2809_UNICAST: &str = "2809008329422600000100000000000002010020000031000000bb80000000181427000100000003000100000000001100000000001600180000000000000000000000000000000008130000007800810001000000000000040b0101007000000507000200010002000002000010000008023805c0a8016c6c782d64616e7465003300";

    #[test]
    fn modern_tx_flow_status_captures() {
        let zero = parse_tx_flows(&hex("28090016294126000001000000000000020000000000")).unwrap();
        assert!(zero.items.is_empty());

        let u = &parse_tx_flows(&hex(TX_2809_UNICAST)).unwrap().items[0];
        assert_eq!((u.id, u.multicast), (1, false));
        assert_eq!(u.sample_rate, Some(48_000));
        assert_eq!(u.encoding, Some(24));
        assert_eq!(u.channels, vec![1, 2]);
        assert_eq!(u.address, Some("192.168.1.108".parse().unwrap()));
        assert_eq!(u.port, Some(0x3805));
        assert_eq!(u.peer.as_deref(), Some("lx-dante"));

        let m = &parse_tx_flows(&hex("2809007802a02600000100000000000002010020000232000000bb8000000018142700020000000300020000000000020000000000160018000f424000000000000000000000000008130000000000000001000000000000040b01010070000005070002000100020000020000100000080210e1efffff38")).unwrap().items[0];
        assert_eq!((m.id, m.multicast), (2, true));
        assert_eq!(m.address, Some("239.255.255.56".parse().unwrap()));
        assert_eq!(m.port, Some(4321));
        assert_eq!(m.peer, None);
        assert_eq!(m.channels, vec![1, 2]);
    }

    #[test]
    fn modern_tx_flow_status_rejects_malformed() {
        let good = hex(TX_2809_UNICAST);
        for len in 0..good.len() {
            assert!(parse_tx_flows(&good[..len]).is_err(), "{len}");
        }
        let mutate = |at: usize, v: u16| {
            let mut b = good.clone();
            b[at..at + 2].copy_from_slice(&v.to_be_bytes());
            parse_tx_flows(&b)
        };
        assert!(mutate(18, 18).is_err(), "record pointer into the table");
        assert!(mutate(34, 3).is_err(), "flow id beyond capacity");
        assert!(mutate(52, 0).is_err(), "no flow name");
        assert!(mutate(92, u16::MAX).is_err(), "endpoint out of range");
        let unknown_type = mutate(46, 0x9999).unwrap();
        assert!(!unknown_type.items[0].multicast);
        for at in 10..good.len() {
            let mut b = good.clone();
            b[at] ^= 0xff;
            let _ = parse_tx_flows(&b);
        }
    }

    const RX_2809: &str = "2809007401c93600000100000000000002010020000231000000bb8000000018142200010000000300010000000000010000000000160018000f42400000000000000000000000000a0e000000000000000000000001006c00000000040001010064000008023801c0a8013d0001000200000100";

    #[test]
    fn modern_rx_flow_status_captures() {
        let empty = parse_rx_flows(&hex("28090016285636000001000000000000020000020002")).unwrap();
        assert!(empty.items.is_empty());
        let f = &parse_rx_flows(&hex(RX_2809)).unwrap().items[0];
        assert_eq!((f.id, f.direction, f.multicast), (1, Direction::Rx, false));
        assert_eq!(f.sample_rate, Some(48_000));
        assert_eq!(f.encoding, Some(24));
        assert_eq!(f.latency_us, Some(1000));
        assert_eq!(f.address, Some("192.168.1.61".parse().unwrap()));
        assert_eq!(f.port, Some(0x3801));
        // subscription/rx_flow_status_response.bin
        let g = &parse_rx_flows(&hex("280900743b903600000100000000000002010020009831000000bb8000000018142200010000000300010000000000010000000000160018000f42400000000000000000000000000a0e000000000000000000000002006c0000000004000101006400000802380fc0a8015e0002000200000100")).unwrap().items[0];
        assert_eq!(g.address, Some("192.168.1.94".parse().unwrap()));
    }

    #[test]
    fn modern_rx_flow_status_rejects_malformed() {
        let good = hex(RX_2809);
        for len in 0..good.len() {
            assert!(parse_rx_flows(&good[..len]).is_err());
        }
        let cases: [(usize, Vec<u8>); 13] = [
            (32, vec![0x99, 0x99]),
            (16, vec![0]),
            (17, vec![3]),
            (18, vec![0, 18]),
            (34, vec![0, 0]),
            (34, vec![0, 3]),
            (40, vec![0, 0]),
            (52, vec![0, 0]),
            (54, vec![0xff, 0xff]),
            (24, vec![0, 0, 0, 0]),
            (28, vec![0, 0, 0, 0]),
            (84, vec![0, 0]),
            (86, vec![0xff, 0xff]),
        ];
        for (at, v) in cases {
            let mut b = good.clone();
            b[at..at + v.len()].copy_from_slice(&v);
            assert!(parse_rx_flows(&b).is_err(), "mutation at {at}");
        }
        assert_eq!(parse_rx_flows(&hex("2809000a285636000030")), Err(ProtocolError::Rejected { code: 0x30 }));
    }

    #[test]
    fn request_bytes_match_shipping_controller() {
        assert_eq!(request_tx_flows(7, 0).bytes, hex("27290010 0007 2200 0000 0001 0001 0000"));
        assert_eq!(&request_tx_flows(7, 1).bytes[12..14], &[0, 17]);
        assert_eq!(request_rx_flows(0x033a, 0).bytes, hex("27290010 033a 3200 0000 0001 0001 0000"));
        assert_eq!(
            request_tx_flows_2809(PROTOCOL_ARC_2809, 0x292c).unwrap().bytes,
            hex("28090022292c26000000000000000000000100010001000000000000000000000000")
        );
        assert_eq!(
            request_rx_flows_2809(PROTOCOL_ARC_2809, 0x2856, 1).unwrap().bytes,
            hex("28090022285636000000000000000000000100010000000000000000830283060310")
        );
        assert_eq!(
            request_rx_flows_2809(PROTOCOL_ARC_2809, 0x2857, 16).unwrap().bytes,
            hex("28090022285736000000000000000000000100100000000000000000830283060310")
        );
        // captured subscription/rx_flow_status_request.bin
        assert_eq!(
            request_rx_flows_2809(PROTOCOL_ARC_2809, 0x3b90, 1).unwrap().bytes,
            hex("280900223b9036000000000000000000000100010000000000000000830283060310")
        );
        assert!(request_rx_flows_2809(PROTOCOL_ARC_2729, 1, 1).is_err());
        assert!(request_tx_flows_2809(PROTOCOL_ARC_2729, 1).is_err());
        assert!(request_rx_flows_2809(PROTOCOL_ARC_280F, 1, 0).is_err());
    }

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

    #[test]
    fn create_and_delete_match_captures() {
        for (channels, options, txn, expected) in [
            (vec![1u16, 2], 0x0071u16, 0x15e0u16, "2809006a15e02601000000000071000001010014162b0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a15000000000000000100000000000000000000040b0000000000000507000200010002000002000000"),
            (vec![2], 0x0071, 0x1600, "2809006816002601000000000071000001010014162a0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a14000000000000000100000000000000000000040a000000000000040600010002000002000000"),
            (vec![1, 2], 0x0001, 0x171d, "2809006a171d2601000000000001000001010014162b0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a15000000000000000100000000000000000000040b0000000000000507000200010002000002000000"),
        ] {
            let r = request_create_multicast_flow_2809(txn, &channels, options, 2).unwrap();
            assert_eq!(r.bytes, hex(expected));
            assert_eq!(parse_create_multicast_flow_request(&r.bytes).unwrap(), channels);
        }
        assert_eq!(request_create_multicast_flow(0x171d, &[1, 2]).unwrap().bytes, hex("2809006a171d2601000000000001000001010014162b0000000000030002000000000002000000000000000000000000000000000000000000000000000000000a15000000000000000100000000000000000000040b0000000000000507000200010002000002000000"));
        for bad in [vec![], vec![0], vec![1, 1]] {
            assert!(request_create_multicast_flow(1, &bad).is_err());
        }
        assert!(request_create_multicast_flow(1, &(1..=87).collect::<Vec<_>>()).is_err());
        assert!(request_create_multicast_flow(1, &(1..=86).collect::<Vec<_>>()).is_ok());
        assert!(request_create_multicast_flow_2809(1, &[1], 2, 2).is_err());

        let ack = hex("2809006e15e0260100010000000000000101002032006e040000000000000018142700020000000300020000000000020000000000140018000f424000000000000000000000000008130000000000000001000000000000040b0000000000000507000200010002000002000010");
        let created = parse_create_multicast_flow(&ack).unwrap();
        assert_eq!((created.id, created.multicast), (2, true));
        assert_eq!(created.channels, vec![1, 2]);

        let legacy = request_create_multicast_flow_legacy(PROTOCOL_ARC_2729, 0, 1, &[1, 2]).unwrap();
        let mut expected = hex("2729003c00002201 0000 0101 0010 0000 0001 0002");
        expected.extend_from_slice(&[0; 10]);
        expected.extend_from_slice(&[0, 2, 0, 1, 0, 2, 0, 0x28, 0, 0, 0x0a, 0]);
        expected.extend_from_slice(&[0; 14]);
        expected.extend_from_slice(&[0, 1, 0, 0]);
        assert_eq!(legacy.bytes, expected);
        assert_eq!(parse_create_multicast_flow_request(&legacy.bytes).unwrap(), vec![1, 2]);
        assert!(request_create_multicast_flow_legacy(PROTOCOL_ARC_2809, 0, 1, &[1]).is_err());
        assert!(request_create_multicast_flow_legacy(PROTOCOL_ARC_2729, 0, 33, &[1]).is_err());

        assert_eq!(request_delete_flow(0, 3).bytes, hex("27290010 0000 2202 0000 0001 0000 0003"));
        assert_eq!(
            request_delete_flow_2809(0x1602, 2).unwrap().bytes,
            hex("28090022160226020000000000000000 0001 0003 0000 0002 00000000000000000000")
        );
        assert!(request_delete_flow_2809(0x1602, 1).is_err());
    }

    #[test]
    fn creation_ack_rejects_malformed() {
        let ack = hex("2809006e15e0260100010000000000000101002032006e040000000000000018142700020000000300020000000000020000000000140018000f424000000000000000000000000008130000000000000001000000000000040b0000000000000507000200010002000002000010");
        for len in 0..ack.len() {
            assert!(parse_create_multicast_flow(&ack[..len]).is_err());
        }
        for at in 10..ack.len() {
            let mut b = ack.clone();
            b[at] ^= 0x5a;
            let _ = parse_create_multicast_flow(&b);
        }
    }

    #[test]
    fn encoders_and_parsers_agree() {
        let tx = vec![
            Flow {
                id: 1,
                direction: Direction::Tx,
                multicast: true,
                address: Some("239.69.1.2".parse().unwrap()),
                port: Some(4321),
                channels: vec![3, 0, 4],
                sample_rate: Some(96_000),
                encoding: Some(32),
                latency_us: None,
                peer: None,
            },
            Flow {
                id: 17,
                direction: Direction::Tx,
                multicast: true,
                address: None,
                port: None,
                channels: vec![1, 2],
                sample_rate: Some(48_000),
                encoding: Some(24),
                latency_us: None,
                peer: None,
            },
        ];
        let page = parse_tx_flows(&encode_tx_flows_reply(9, &tx, false)).unwrap();
        assert_eq!(page.items, tx);

        let rx = vec![
            Flow {
                id: 2,
                direction: Direction::Rx,
                multicast: false,
                address: Some("192.168.1.108".parse().unwrap()),
                port: Some(0x3813),
                channels: vec![21, 0, 22],
                sample_rate: Some(48_000),
                encoding: Some(24),
                latency_us: Some(2000),
                peer: None,
            },
            Flow {
                id: 5,
                direction: Direction::Rx,
                multicast: true,
                address: Some("239.255.255.56".parse().unwrap()),
                port: Some(4321),
                channels: vec![200],
                sample_rate: Some(48_000),
                encoding: Some(24),
                latency_us: Some(1000),
                peer: None,
            },
        ];
        let page = parse_rx_flows(&encode_rx_flows_reply(9, &rx, true)).unwrap();
        assert!(page.more);
        assert_eq!(page.items, rx);
        assert!(parse_rx_flows(&encode_rx_flows_reply(9, &[], false)).unwrap().items.is_empty());
        assert!(parse_tx_flows(&encode_tx_flows_reply(9, &[], false)).unwrap().items.is_empty());
    }
}
