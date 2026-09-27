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
//!
//! | File          | Owns                                                          |
//! |---------------|---------------------------------------------------------------|
//! | `consts`      | flow opcodes, flow types, page and packet limits              |
//! | `generation`  | which flow family a device speaks; start-based requests       |
//! | `requests`    | the legacy and modern flow inventory queries                  |
//! | `endpoint`    | the `08 02 port ipv4` / `04 02 port` descriptor, read + write |
//! | `legacy_page` | the legacy `max, count, pointers…` page table, read + write   |
//! | `segments`    | the modern segmented-record walker                            |
//! | `tx`          | TX flow parsing, both generations                             |
//! | `rx`          | RX flow parsing, both generations                             |
//! | `create`      | multicast create/delete, the allocation ack, decoding a create|
//! | `encode`      | the simulator's legacy TX/RX flow page encoders               |

mod consts;
mod create;
mod encode;
mod endpoint;
mod generation;
mod legacy_page;
mod requests;
mod rx;
mod segments;
mod tx;

pub use consts::*;
pub use create::*;
pub use encode::*;
pub use generation::*;
pub use requests::*;
pub use rx::parse_rx_flows;
pub use tx::parse_tx_flows;
