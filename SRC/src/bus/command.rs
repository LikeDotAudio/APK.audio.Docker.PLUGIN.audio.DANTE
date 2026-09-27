// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The command door's payloads: decoding a command, answering it.

use crate::model::{Command, CommandOutcome};
use serde_json::{Value, json};

/// A command payload, decoded. Accepts one `model::Command` object; an
/// optional `"id"` beside `"op"` is echoed on the result so a caller can match
/// answers to questions (serde ignores it when decoding the command itself).
pub fn parse_command(payload: &[u8]) -> Result<(Command, Option<Value>), String> {
    let value: Value = serde_json::from_slice(payload).map_err(|e| format!("not JSON: {e}"))?;
    let id = value.get("id").cloned();
    let command: Command = serde_json::from_value(value).map_err(|e| format!("not a dante command: {e}"))?;
    Ok((command, id))
}

/// The result payload: the outcome, plus the caller's `id` when it sent one.
pub fn result_json(outcome: &CommandOutcome, id: Option<&Value>) -> Value {
    let mut v = serde_json::to_value(outcome).unwrap_or_else(|_| json!({ "ok": outcome.ok, "detail": outcome.detail }));
    if let (Value::Object(map), Some(id)) = (&mut v, id) {
        map.insert("id".into(), id.clone());
    }
    v
}

/// A payload that did not decode still gets an answer — silence would leave
/// the sender unable to tell a typo from a dead plugin.
pub fn rejection_json(why: &str, id: Option<&Value>) -> Value {
    let mut v = json!({ "ok": false, "detail": why });
    if let (Value::Object(map), Some(id)) = (&mut v, id) {
        map.insert("id".into(), id.clone());
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_decodes_and_its_id_is_echoed() {
        let (c, id) = parse_command(
            br#"{"op":"subscribe","id":"q7","rx_device":"Desk","rx_channel":3,"tx_device":"Stagebox","tx_channel":"Ch1"}"#,
        )
        .unwrap();
        assert_eq!(c.target(), "Desk");
        let outcome = CommandOutcome { command: c, ok: true, detail: "success".into() };
        let v = result_json(&outcome, id.as_ref());
        assert_eq!(v["id"], "q7");
        assert_eq!(v["command"]["op"], "subscribe");
        assert!(parse_command(b"not json").is_err());
        assert!(parse_command(br#"{"op":"format_the_disk"}"#).is_err());
        assert_eq!(rejection_json("nope", None)["ok"], false);
    }
}
