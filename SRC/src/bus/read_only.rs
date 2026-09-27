// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The watch-only veto: [`is_write`] and the [`ReadOnly`] hook.

use crate::hooks::Hook;
use crate::model::{Command, Device};

/// Does this command change the device? `Refresh` only reads — it asks the
/// device the same questions interrogation already asks — so it is allowed on
/// a watched-only network; everything else writes.
pub fn is_write(command: &Command) -> bool {
    !matches!(command, Command::Refresh { .. })
}

/// The veto that makes this controller a watcher. Registered when
/// `control_enabled = false`; refuses every write before it reaches the wire,
/// whichever door it came in by (MQTT, the house `outgoing/command`, the CLI
/// using the same `Hooks`). A hook rather than an `if` in the intake so the
/// refusal is the SAME code path as any other policy veto and shows up in the
/// outcome's `detail` as `read_only: …`.
pub struct ReadOnly;

impl Hook for ReadOnly {
    fn name(&self) -> &str {
        "read_only"
    }
    fn before_command(&self, command: &Command, _target: Option<&Device>) -> Result<(), String> {
        if is_write(command) {
            Err("control_enabled = false in config.ini — this controller only watches".to_string())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_refuses_writes_and_allows_refresh() {
        let ro = ReadOnly;
        assert!(ro.before_command(&Command::Identify { device: "Desk".into() }, None).is_err());
        assert!(ro.before_command(&Command::Unsubscribe { rx_device: "Desk".into(), rx_channel: 1 }, None).is_err());
        assert!(ro.before_command(&Command::Refresh { device: "Desk".into() }, None).is_ok());
        // Through the registry the refusal names the hook.
        let hooks = crate::hooks::Hooks::new();
        hooks.add(std::sync::Arc::new(ReadOnly));
        let why = hooks.check(&Command::Identify { device: "Desk".into() }, None).unwrap_err();
        assert!(why.starts_with("read_only: "), "{why}");
    }
}
