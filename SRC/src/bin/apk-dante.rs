// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `apk-dante` — the Dante controller as its own container: mDNS browse, ARC
//! interrogation and control, heartbeat/conmon listening, MQTT bus. It left
//! `orchestrator/src/workers/discovery.rs` in PLAN-3316.01 as a browse loop;
//! `run_controller_agent` is what that loop grew into. Whether it may WRITE to
//! devices is `control_enabled` in config.ini (read-only by default).

apk_plugin_runner::main!(token = "dante", lib = apkaudio_dante, run = [run_controller_agent]);
