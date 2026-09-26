// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Hooks — how anything outside the controller hears about, and may veto, what
//! happens inside it.
//!
//! Owns: the [`Event`] vocabulary, the [`Hook`] trait and the [`Hooks`]
//! registry. The controller EMITS; the MQTT bus, the discovery-engine bridge,
//! the CLI's printer and any test are all just hooks. Nothing in the
//! controller knows MQTT exists — that is the point of the seam.
//!
//! TWO KINDS OF CALL:
//!   · `on_event` — after the fact, cannot fail, cannot change anything.
//!   · `before_command` — before a command reaches the wire; returning `Err`
//!     vetoes it and the reason is the outcome's detail. This is where a
//!     "this desk is locked for the show" policy lives, outside the codec.
//!
//! A hook must be quick: it is called on the controller's thread. Anything
//! slow belongs on the hook's own thread behind a channel.

use crate::model::{Command, CommandOutcome, Device, DeviceKey, Direction, Subscription};
use std::sync::{Arc, RwLock};

/// Something that happened, with a snapshot of the state it concerns.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// First advertisement of a device we had not seen.
    DeviceAppeared(Device),
    /// Anything about a known device changed (identity, settings, counts, clock).
    DeviceUpdated(Device),
    /// Its last advertisement went away (goodbye or TTL).
    DeviceLeft(Device),
    /// A device's advertised name changed; `old` is retired.
    DeviceRenamed { old: DeviceKey, device: Device },
    /// Channel list for one direction re-read and differs from before.
    ChannelsChanged { device: DeviceKey, direction: Direction },
    /// A receive channel's subscription appeared, changed status, or cleared
    /// (`now: None`).
    SubscriptionChanged { before: Option<Subscription>, now: Option<Subscription>, rx_device: DeviceKey, rx_channel: u16 },
    /// Heartbeat/metering update — levels and signal presence; high rate, so
    /// hooks that do not care should ignore it cheaply.
    Metering { device: DeviceKey, levels: Vec<(Direction, u16, f32)> },
    /// A command finished (or was vetoed).
    CommandCompleted(CommandOutcome),
    /// Talking to a device failed; the device is still believed present.
    ControlError { device: DeviceKey, detail: String },
}

/// Implement any subset; every method has a do-nothing default.
pub trait Hook: Send + Sync {
    /// A short name for logs and the plugin API document.
    fn name(&self) -> &str;
    fn on_event(&self, _event: &Event) {}
    /// Return `Err(reason)` to stop the command before it is sent.
    fn before_command(&self, _command: &Command, _target: Option<&Device>) -> Result<(), String> {
        Ok(())
    }
}

/// The registry. Clone it freely — it is an `Arc` inside.
#[derive(Clone, Default)]
pub struct Hooks {
    inner: Arc<RwLock<Vec<Arc<dyn Hook>>>>,
}

impl Hooks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, hook: Arc<dyn Hook>) {
        self.inner.write().expect("hooks lock").push(hook);
    }

    pub fn names(&self) -> Vec<String> {
        self.inner.read().expect("hooks lock").iter().map(|h| h.name().to_string()).collect()
    }

    /// Deliver to every hook. A panicking hook is caught and does not take
    /// the controller, or the hooks after it, down with it.
    pub fn emit(&self, event: &Event) {
        let hooks = self.inner.read().expect("hooks lock").clone();
        for hook in hooks {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook.on_event(event)));
        }
    }

    /// First veto wins, and names who vetoed.
    pub fn check(&self, command: &Command, target: Option<&Device>) -> Result<(), String> {
        let hooks = self.inner.read().expect("hooks lock").clone();
        for hook in hooks {
            hook.before_command(command, target).map_err(|why| format!("{}: {why}", hook.name()))?;
        }
        Ok(())
    }
}

/// A hook from two closures — for tests, the CLI and one-liners.
pub struct FnHook<E, B>
where
    E: Fn(&Event) + Send + Sync,
    B: Fn(&Command, Option<&Device>) -> Result<(), String> + Send + Sync,
{
    pub name: String,
    pub on_event: E,
    pub before_command: B,
}

impl<E, B> Hook for FnHook<E, B>
where
    E: Fn(&Event) + Send + Sync,
    B: Fn(&Command, Option<&Device>) -> Result<(), String> + Send + Sync,
{
    fn name(&self) -> &str {
        &self.name
    }
    fn on_event(&self, event: &Event) {
        (self.on_event)(event)
    }
    fn before_command(&self, command: &Command, target: Option<&Device>) -> Result<(), String> {
        (self.before_command)(command, target)
    }
}

/// Just an event listener.
pub fn listener(name: &str, f: impl Fn(&Event) + Send + Sync + 'static) -> Arc<dyn Hook> {
    Arc::new(FnHook { name: name.to_string(), on_event: f, before_command: |_: &Command, _: Option<&Device>| Ok(()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_veto_names_the_hook_and_a_panic_is_contained() {
        let hooks = Hooks::new();
        let seen = Arc::new(Mutex::new(0));
        let s = seen.clone();
        hooks.add(listener("boom", |_| panic!("hook bug")));
        hooks.add(listener("count", move |_| *s.lock().unwrap() += 1));
        hooks.add(Arc::new(FnHook {
            name: "showlock".into(),
            on_event: |_: &Event| {},
            before_command: |_: &Command, _: Option<&Device>| Err("show in progress".into()),
        }));
        hooks.emit(&Event::DeviceLeft(Device::new("x")));
        assert_eq!(*seen.lock().unwrap(), 1);
        let c = Command::Identify { device: "x".into() };
        assert_eq!(hooks.check(&c, None).unwrap_err(), "showlock: show in progress");
    }
}
