//! Input events from the UI and their translation to IronRDP input operations.

use ironrdp_input::{MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum RdpInput {
    /// Pointer position in remote desktop pixels.
    Move {
        x: u16,
        y: u16,
    },
    /// 0 left, 1 middle, 2 right, 3 back, 4 forward.
    Button {
        button: u8,
        down: bool,
    },
    /// Positive = away from the user / right.
    Wheel {
        delta: i16,
        horizontal: bool,
    },
    /// Scan code set 1; `0xE0xx` = extended key.
    Key {
        scancode: u16,
        down: bool,
    },
    /// A character without a scan code.
    Unicode {
        ch: char,
        down: bool,
    },
    /// Release every pressed key and button (focus lost).
    ReleaseAll,
    CtrlAltDel,
}

fn scancode(code: u16) -> Option<Scancode> {
    match code {
        0x0000..=0x00FF => Some(Scancode::from_u8(false, code as u8)),
        0xE000..=0xE0FF => Some(Scancode::from_u8(true, (code & 0xFF) as u8)),
        _ => None,
    }
}

fn key(code: u16, down: bool) -> Option<Operation> {
    let s = scancode(code)?;
    Some(if down { Operation::KeyPressed(s) } else { Operation::KeyReleased(s) })
}

/// Operations for one UI event. `None` for invalid input and for `ReleaseAll`, which the
/// session handles with `Database::release_all`.
pub fn to_operations(ev: &RdpInput) -> Option<Vec<Operation>> {
    Some(match *ev {
        RdpInput::Move { x, y } => vec![Operation::MouseMove(MousePosition { x, y })],
        RdpInput::Button { button, down } => {
            let b = MouseButton::from_web_button(button)?;
            vec![if down { Operation::MouseButtonPressed(b) } else { Operation::MouseButtonReleased(b) }]
        }
        RdpInput::Wheel { delta, horizontal } => {
            vec![Operation::WheelRotations(WheelRotations { is_vertical: !horizontal, rotation_units: delta })]
        }
        RdpInput::Key { scancode, down } => vec![key(scancode, down)?],
        RdpInput::Unicode { ch, down } => {
            vec![if down { Operation::UnicodeKeyPressed(ch) } else { Operation::UnicodeKeyReleased(ch) }]
        }
        RdpInput::ReleaseAll => return None,
        RdpInput::CtrlAltDel => [(0x1D, true), (0x38, true), (0xE053, true), (0xE053, false), (0x38, false), (0x1D, false)]
            .into_iter()
            .map(|(c, d)| key(c, d))
            .collect::<Option<Vec<_>>>()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_input::Operation as Op;

    fn keys(ops: &[Op]) -> Vec<(bool, u16)> {
        ops.iter()
            .map(|o| match o {
                Op::KeyPressed(s) => (true, s.as_u16()),
                Op::KeyReleased(s) => (false, s.as_u16()),
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    #[test]
    fn ctrl_alt_del_sequence() {
        let ops = to_operations(&RdpInput::CtrlAltDel).unwrap();
        assert_eq!(keys(&ops), vec![(true, 0x1D), (true, 0x38), (true, 0xE053), (false, 0xE053), (false, 0x38), (false, 0x1D)]);
    }

    #[test]
    fn extended_scancode_flag() {
        let ops = to_operations(&RdpInput::Key { scancode: 0xE04B, down: true }).unwrap();
        match &ops[0] {
            Op::KeyPressed(s) => assert_eq!(s.as_u8(), (true, 0x4B)),
            other => panic!("{other:?}"),
        }
        let ops = to_operations(&RdpInput::Key { scancode: 0x1E, down: false }).unwrap();
        match &ops[0] {
            Op::KeyReleased(s) => assert_eq!(s.as_u8(), (false, 0x1E)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn invalid_scancodes_are_ignored() {
        assert!(to_operations(&RdpInput::Key { scancode: 0x1FF, down: true }).is_none());
        assert!(to_operations(&RdpInput::Key { scancode: 0xE100, down: true }).is_none());
    }

    #[test]
    fn release_all_sends_key_ups() {
        let mut db = ironrdp_input::Database::new();
        let _ = db.apply(to_operations(&RdpInput::Key { scancode: 0x1D, down: true }).unwrap());
        let _ = db.apply(to_operations(&RdpInput::Button { button: 0, down: true }).unwrap());
        let events = db.release_all();
        assert_eq!(events.len(), 2, "one key up, one button up: {events:?}");
        assert!(!db.is_key_pressed(ironrdp_input::Scancode::from_u8(false, 0x1D)));
    }

    #[test]
    fn mouse_and_wheel() {
        assert!(matches!(
            to_operations(&RdpInput::Move { x: 3, y: 4 }).unwrap()[0],
            Op::MouseMove(ironrdp_input::MousePosition { x: 3, y: 4 })
        ));
        assert!(matches!(
            to_operations(&RdpInput::Button { button: 2, down: true }).unwrap()[0],
            Op::MouseButtonPressed(ironrdp_input::MouseButton::Right)
        ));
        assert!(to_operations(&RdpInput::Button { button: 9, down: true }).is_none());
        match &to_operations(&RdpInput::Wheel { delta: -120, horizontal: true }).unwrap()[0] {
            Op::WheelRotations(w) => assert!(!w.is_vertical && w.rotation_units == -120),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn input_json_shape() {
        let e: RdpInput = serde_json::from_str(r#"{"type":"key","scancode":57427,"down":true}"#).unwrap();
        assert!(matches!(e, RdpInput::Key { scancode: 0xE053, down: true }));
        let e: RdpInput = serde_json::from_str(r#"{"type":"ctrlAltDel"}"#).unwrap();
        assert!(matches!(e, RdpInput::CtrlAltDel));
        let e: RdpInput = serde_json::from_str(r#"{"type":"releaseAll"}"#).unwrap();
        assert!(matches!(e, RdpInput::ReleaseAll));
    }
}
