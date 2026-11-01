// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `apk-dante` — the Dante controller as its own container: mDNS browse, ARC
//! interrogation and control, heartbeat/conmon listening, MQTT bus. It left
//! `orchestrator/src/workers/discovery.rs` in PLAN-3316.01 as a browse loop;
//! `run_controller_agent` is what that loop grew into. Whether it may WRITE to
//! devices is `control_enabled` in config.ini (read-only by default).

// `panels = [dante, dante_channels]`: every Dante device presents its own panel,
// retained at `APK.audio/System/Gui/Panels/dante-<device>` (`device_depth: 1`,
// the tree is `Device/<device>/<field>`), and every channel its own at
// `dante-<device>-Channel-<n>` (`device_path: "+/Channel/+"`).
//
// `manifest = "agent.toml"` (ROAD-3478): the manifest is compiled in, and the
// runner serves `GET /status` / `GET /telemetry` on 127.0.0.1:8197 — `running`
// until the first mDNS advertisement, ARC reply or heartbeat, `serving` after.
apk_plugin_runner::main!(token = "dante", lib = apkaudio_dante, run = [run_controller_agent], panels = [dante, dante_channels], manifest = "agent.toml");
