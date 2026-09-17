// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `apk-dante` — Dante discovery (mDNS + SAP) as its own container. It left `orchestrator/src/workers/discovery.rs`
//! in PLAN-3316.01; the browse loop itself is unchanged.

apk_plugin_runner::main!(token = "dante", lib = apkaudio_dante, run = [run_browse_agent]);
