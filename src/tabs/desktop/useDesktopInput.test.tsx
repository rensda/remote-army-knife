import { useRef } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { META_ALONE_DELAY_MS, useDesktopInput, type DesktopInput, type InputMode } from "./useDesktopInput";

function Harness({
  send,
  mode = "characters",
  active = true,
  mac,
  onFocus,
}: {
  send: (e: DesktopInput) => void;
  mode?: InputMode;
  active?: boolean;
  mac?: boolean;
  onFocus?: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const remote = useRef({ w: 100, h: 50 });
  const h = useDesktopInput({
    send,
    mode,
    active,
    box,
    canvas,
    remote,
    onToggleStats: () => {},
    onToggleFullscreen: () => {},
    mac,
    onFocus,
  });
  return (
    <div ref={box} aria-label="desk" tabIndex={0} {...h}>
      <canvas ref={canvas} />
    </div>
  );
}

function setup(mode: InputMode = "characters", active = true, mac?: boolean) {
  const sent: DesktopInput[] = [];
  render(<Harness send={(e) => sent.push(e)} mode={mode} active={active} mac={mac} />);
  return { sent, desk: screen.getByLabelText("desk") };
}

test("characters mode: printable characters as chars, special keys as keys", () => {
  const { sent, desk } = setup();
  fireEvent.keyDown(desk, { code: "Semicolon", key: "ö" });
  fireEvent.keyUp(desk, { code: "Semicolon", key: "Ö" });
  fireEvent.keyDown(desk, { code: "ArrowLeft", key: "ArrowLeft" });
  fireEvent.keyDown(desk, { code: "KeyC", key: "c", ctrlKey: true });
  expect(sent).toEqual([
    { kind: "char", ch: "ö", code: "Semicolon", down: true },
    { kind: "char", ch: "ö", code: "Semicolon", down: false },
    { kind: "key", code: "ArrowLeft", key: "ArrowLeft", down: true },
    { kind: "key", code: "KeyC", key: "c", down: true },
  ]);
});

test("characters mode: AltGr releases the fake Ctrl and sends the character", () => {
  const { sent, desk } = setup();
  fireEvent.keyDown(desk, { code: "ControlLeft", key: "Control", ctrlKey: true });
  fireEvent.keyDown(desk, { code: "AltRight", key: "AltGraph", ctrlKey: true, altKey: true, modifierAltGraph: true });
  fireEvent.keyDown(desk, { code: "KeyQ", key: "@", ctrlKey: true, altKey: true, modifierAltGraph: true });
  expect(sent).toEqual([
    { kind: "key", code: "ControlLeft", key: "Control", down: true },
    { kind: "key", code: "ControlLeft", key: "Control", down: false },
    { kind: "char", ch: "@", code: "KeyQ", down: true },
  ]);
});

test("characters mode: dead keys wait for the composed character", () => {
  const { sent, desk } = setup();
  fireEvent.keyDown(desk, { code: "Equal", key: "Dead" });
  fireEvent.keyDown(desk, { code: "KeyE", key: "é" });
  expect(sent).toEqual([{ kind: "char", ch: "é", code: "KeyE", down: true }]);
});

test("physical_mode_sends_dead_keys_and_altgr_as_keys", () => {
  const { sent, desk } = setup("physical");
  fireEvent.keyDown(desk, { code: "Equal", key: "Dead" });
  fireEvent.keyDown(desk, { code: "AltRight", key: "AltGraph", ctrlKey: true, altKey: true, modifierAltGraph: true });
  fireEvent.keyDown(desk, { code: "Semicolon", key: "ö" });
  expect(sent).toEqual([
    { kind: "key", code: "Equal", key: "Dead", down: true },
    { kind: "key", code: "AltRight", key: "AltGraph", down: true },
    { kind: "key", code: "Semicolon", key: "ö", down: true },
  ]);
});

test("physical_mode_altgr_releases_the_fake_ctrl", () => {
  const { sent, desk } = setup("physical");
  fireEvent.keyDown(desk, { code: "ControlLeft", key: "Control", ctrlKey: true });
  fireEvent.keyDown(desk, { code: "AltRight", key: "AltGraph", ctrlKey: true, altKey: true, modifierAltGraph: true });
  fireEvent.keyDown(desk, { code: "KeyQ", key: "@", ctrlKey: true, altKey: true, modifierAltGraph: true });
  expect(sent).toEqual([
    { kind: "key", code: "ControlLeft", key: "Control", down: true },
    { kind: "key", code: "ControlLeft", key: "Control", down: false },
    { kind: "key", code: "AltRight", key: "AltGraph", down: true },
    { kind: "key", code: "KeyQ", key: "@", down: true },
  ]);
});

test("Ctrl+Alt+End is Ctrl+Alt+Del, F11 and Ctrl+Shift+F9 stay local", () => {
  const { sent, desk } = setup();
  fireEvent.keyDown(desk, { code: "End", key: "End", ctrlKey: true, altKey: true });
  fireEvent.keyDown(desk, { code: "F11", key: "F11" });
  fireEvent.keyDown(desk, { code: "F9", key: "F9", ctrlKey: true, shiftKey: true });
  expect(sent).toEqual([{ kind: "ctrlAltDel" }]);
});

test("blur_releases_all_pressed_keys", () => {
  const { sent, desk } = setup();
  fireEvent.keyDown(desk, { code: "ShiftLeft", key: "Shift" });
  fireEvent.blur(desk);
  expect(sent.at(-1)).toEqual({ kind: "releaseAll" });
});

test("window_focus_does_not_report_focus_when_another_element_is_active", () => {
  const onFocus = vi.fn();
  render(<Harness send={() => {}} onFocus={onFocus} />);
  fireEvent.focus(window);
  expect(onFocus).not.toHaveBeenCalled();
  screen.getByLabelText("desk").focus();
  onFocus.mockClear();
  fireEvent.focus(window);
  expect(onFocus).toHaveBeenCalledTimes(1);
});

test("wheel accumulates touchpad deltas", () => {
  const { sent, desk } = setup();
  for (let i = 0; i < 10; i++) fireEvent.wheel(desk, { deltaY: 10, deltaMode: 0 });
  expect(sent).toEqual([{ kind: "wheel", delta: -120, horizontal: false }]);
});

test("inactive: nothing is sent", () => {
  const { sent, desk } = setup("characters", false);
  fireEvent.keyDown(desk, { code: "KeyA", key: "a" });
  fireEvent.wheel(desk, { deltaY: 300 });
  expect(sent).toEqual([]);
});

test("app shortcuts do not reach window listeners", () => {
  const { desk } = setup();
  const onWindowKey = vi.fn();
  window.addEventListener("keydown", onWindowKey);
  fireEvent.keyDown(desk, { code: "KeyW", key: "w", ctrlKey: true });
  window.removeEventListener("keydown", onWindowKey);
  expect(onWindowKey).not.toHaveBeenCalled();
});

// --- macOS: ⌘ acts like a Mac user expects ---

const META = { code: "MetaLeft", key: "Meta" };
const ctrlTap = (code: string, key: string): DesktopInput[] => [
  { kind: "key", code: "ControlLeft", key: "Control", down: true },
  { kind: "key", code, key, down: true },
  { kind: "key", code, key, down: false },
  { kind: "key", code: "ControlLeft", key: "Control", down: false },
];

test("mac_cmd_c_v_x_a_z_f_become_ctrl_shortcuts_without_meta", () => {
  for (const letter of ["c", "v", "x", "a", "z", "f"]) {
    const { sent, desk } = setup("characters", true, true);
    const code = `Key${letter.toUpperCase()}`;
    expect(fireEvent.keyDown(desk, { ...META, metaKey: true })).toBe(false);
    expect(fireEvent.keyDown(desk, { code, key: letter, metaKey: true })).toBe(false); // preventDefault
    expect(fireEvent.keyUp(desk, { code, key: letter, metaKey: true })).toBe(false);
    expect(fireEvent.keyUp(desk, META)).toBe(false);
    expect(sent, letter).toEqual(ctrlTap(code, letter));
    cleanup();
  }
});

test("mac_cmd_shortcut_survives_the_missing_keyup_while_cmd_is_held", () => {
  // macOS does not deliver keyup for keys released while ⌘ is down: nothing may stay pressed.
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.keyDown(desk, { code: "KeyV", key: "v", metaKey: true });
  fireEvent.keyUp(desk, META);
  expect(sent).toEqual(ctrlTap("KeyV", "v"));
});

const WIN_TAP: DesktopInput[] = [
  { kind: "key", code: "MetaLeft", key: "Meta", down: true },
  { kind: "key", code: "MetaLeft", key: "Meta", down: false },
];

describe("mac cmd alone", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.spyOn(document, "hasFocus").mockReturnValue(true);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  test("mac_cmd_alone_is_the_windows_key_shortly_after_release", () => {
    const { sent, desk } = setup("characters", true, true);
    fireEvent.keyDown(desk, { ...META, metaKey: true });
    fireEvent.keyUp(desk, META);
    expect(sent).toEqual([]);
    vi.advanceTimersByTime(META_ALONE_DELAY_MS);
    expect(sent).toEqual(WIN_TAP);
  });

  test("mac_cmd_tab_away_never_sends_the_windows_key", () => {
    // ⌘Tab: macOS keeps the Tab; RAK sees ⌘ down and up, then the window loses focus.
    const { sent, desk } = setup("characters", true, true);
    fireEvent.keyDown(desk, { ...META, metaKey: true });
    fireEvent.keyUp(desk, META);
    fireEvent.blur(window);
    vi.advanceTimersByTime(META_ALONE_DELAY_MS);
    expect(sent.filter((e) => e.kind === "key")).toEqual([]);
  });

  test("mac_cmd_alone_is_dropped_when_the_app_is_no_longer_focused", () => {
    const { sent, desk } = setup("characters", true, true);
    fireEvent.keyDown(desk, { ...META, metaKey: true });
    fireEvent.keyUp(desk, META);
    vi.mocked(document.hasFocus).mockReturnValue(false);
    vi.advanceTimersByTime(META_ALONE_DELAY_MS);
    expect(sent).toEqual([]);
  });

  test("mac_next_key_right_after_cmd_alone_comes_after_the_windows_key", () => {
    const { sent, desk } = setup("characters", true, true);
    fireEvent.keyDown(desk, { ...META, metaKey: true });
    fireEvent.keyUp(desk, META);
    fireEvent.keyDown(desk, { code: "KeyN", key: "n" });
    expect(sent).toEqual([...WIN_TAP, { kind: "char", ch: "n", code: "KeyN", down: true }]);
    vi.advanceTimersByTime(META_ALONE_DELAY_MS);
    expect(sent).toHaveLength(3);
  });
});

test("mac_other_cmd_combos_send_nothing", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  // not prevented: the native menu gets its chance (⌘Q, ⌘H, …)
  expect(fireEvent.keyDown(desk, { code: "KeyR", key: "r", metaKey: true })).toBe(true);
  fireEvent.keyUp(desk, { code: "KeyR", key: "r", metaKey: true });
  fireEvent.keyUp(desk, META);
  // a late keyup after ⌘ is gone stays swallowed too
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.keyDown(desk, { code: "KeyT", key: "t", metaKey: true });
  fireEvent.keyUp(desk, META);
  fireEvent.keyUp(desk, { code: "KeyT", key: "t" });
  expect(sent).toEqual([]);
});

test("mac_menu_shortcuts_reach_the_native_menu_but_no_app_shortcut", () => {
  const { sent, desk } = setup("characters", true, true);
  const onWindowKey = vi.fn();
  window.addEventListener("keydown", onWindowKey);
  for (const [code, key, altKey] of [
    ["KeyQ", "q", false],
    ["KeyH", "h", false],
    ["KeyM", "m", false],
    ["KeyH", "˙", true],
  ] as const) {
    fireEvent.keyDown(desk, { ...META, metaKey: true });
    // true = default not prevented: WKWebView hands the key to the menu (Quit, Hide, Minimize)
    expect(fireEvent.keyDown(desk, { code, key, metaKey: true, altKey }), `${code} ${key}`).toBe(true);
    fireEvent.keyUp(desk, META);
  }
  // the app-owned shortcuts (⌘L, ⌘⇧B, ⌘,) are prevented: they reach neither the menu nor the app
  for (const [code, key, shiftKey] of [
    ["KeyL", "l", false],
    ["KeyB", "B", true],
    ["Comma", ",", false],
  ] as const) {
    fireEvent.keyDown(desk, { ...META, metaKey: true });
    expect(fireEvent.keyDown(desk, { code, key, metaKey: true, shiftKey }), `${code} ${key}`).toBe(false);
    fireEvent.keyUp(desk, META);
  }
  // ⌘C/V/X/A/Z/F stay prevented, or the native Edit menu would also copy/paste locally
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  expect(fireEvent.keyDown(desk, { code: "KeyV", key: "v", metaKey: true })).toBe(false);
  // ⌘ with a key that types nothing stays prevented (WebKit would scroll on ⌘↓)
  expect(fireEvent.keyDown(desk, { code: "ArrowDown", key: "ArrowDown", metaKey: true })).toBe(false);
  fireEvent.keyUp(desk, META);
  window.removeEventListener("keydown", onWindowKey);
  expect(onWindowKey).not.toHaveBeenCalled();
  expect(sent).toEqual(ctrlTap("KeyV", "v"));
});

test("mac_cmd_wheel_never_sends_the_windows_key", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.wheel(desk, { deltaY: 100, deltaMode: 0, metaKey: true });
  fireEvent.keyUp(desk, META);
  expect(sent).toEqual([{ kind: "wheel", delta: -120, horizontal: false }]);
  // also when the desktop takes no input (view-only): ⌘ stays local after a ⌘+wheel
  cleanup();
  const v = setup("characters", false, true);
  fireEvent.keyDown(v.desk, { ...META, metaKey: true });
  fireEvent.wheel(v.desk, { deltaY: 100, deltaMode: 0, metaKey: true });
  fireEvent.keyUp(v.desk, META);
  expect(v.sent).toEqual([]);
});

test("mac_cmd_shift_z_is_ctrl_shift_z", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.keyDown(desk, { code: "ShiftLeft", key: "Shift", metaKey: true, shiftKey: true });
  fireEvent.keyDown(desk, { code: "KeyZ", key: "z", metaKey: true, shiftKey: true });
  fireEvent.keyUp(desk, { code: "ShiftLeft", key: "Shift", metaKey: true });
  fireEvent.keyUp(desk, META);
  expect(sent).toEqual([
    { kind: "key", code: "ShiftLeft", key: "Shift", down: true },
    ...ctrlTap("KeyZ", "z"),
    { kind: "key", code: "ShiftLeft", key: "Shift", down: false },
  ]);
});

test("mac_blur_or_click_while_cmd_is_held_never_sends_the_windows_key_later", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.blur(desk);
  fireEvent.keyUp(desk, META);
  expect(sent).toEqual([{ kind: "releaseAll" }]);
  sent.length = 0;
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.pointerDown(desk, { button: 0, metaKey: true });
  fireEvent.pointerUp(desk, { button: 0, metaKey: true });
  fireEvent.keyUp(desk, META);
  expect(sent.filter((e) => e.kind === "key")).toEqual([]);
});

test("mac_hidden_window_clears_a_pending_cmd", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  const vis = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
  fireEvent(document, new Event("visibilitychange"));
  vis.mockRestore();
  fireEvent.keyUp(desk, META);
  expect(sent).toEqual([{ kind: "releaseAll" }]);
});

test("mac_option_characters_go_out_as_characters_without_alt", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { code: "AltLeft", key: "Alt", altKey: true });
  fireEvent.keyDown(desk, { code: "KeyL", key: "@", altKey: true });
  fireEvent.keyUp(desk, { code: "KeyL", key: "@", altKey: true });
  fireEvent.keyUp(desk, { code: "AltLeft", key: "Alt" });
  expect(sent).toEqual([
    { kind: "char", ch: "@", code: "KeyL", down: true },
    { kind: "char", ch: "@", code: "KeyL", down: false },
  ]);
});

test("mac_option_with_a_special_key_is_alt", () => {
  // ⌥Tab / ⌥F4 still reach the server as Alt+Tab / Alt+F4: Alt goes down with the key.
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { code: "AltLeft", key: "Alt", altKey: true });
  fireEvent.keyDown(desk, { code: "Tab", key: "Tab", altKey: true });
  fireEvent.keyUp(desk, { code: "Tab", key: "Tab", altKey: true });
  fireEvent.keyDown(desk, { code: "KeyL", key: "@", altKey: true });
  fireEvent.keyUp(desk, { code: "KeyL", key: "@", altKey: true });
  fireEvent.keyUp(desk, { code: "AltLeft", key: "Alt" });
  expect(sent).toEqual([
    { kind: "key", code: "AltLeft", key: "Alt", down: true },
    { kind: "key", code: "Tab", key: "Tab", down: true },
    { kind: "key", code: "Tab", key: "Tab", down: false },
    // a character while the server sees Alt: Alt goes up first, like the fake Ctrl of AltGr
    { kind: "key", code: "AltLeft", key: "Alt", down: false },
    { kind: "char", ch: "@", code: "KeyL", down: true },
    { kind: "char", ch: "@", code: "KeyL", down: false },
  ]);
});

test("mac_ctrl_option_forward_delete_is_ctrl_alt_del", () => {
  const { sent, desk } = setup("characters", true, true);
  fireEvent.keyDown(desk, { code: "Delete", key: "Delete", ctrlKey: true, altKey: true });
  fireEvent.keyUp(desk, { code: "Delete", key: "Delete", ctrlKey: true, altKey: true });
  fireEvent.keyDown(desk, { code: "End", key: "End", ctrlKey: true, altKey: true });
  fireEvent.keyDown(desk, { code: "End", key: "End", ctrlKey: true, altKey: true, modifierAltGraph: true });
  expect(sent).toEqual([{ kind: "ctrlAltDel" }, { kind: "ctrlAltDel" }, { kind: "ctrlAltDel" }]);
});

test("mac_physical_mode_sends_option_as_alt_and_cmd_c_as_ctrl_c", () => {
  const { sent, desk } = setup("physical", true, true);
  fireEvent.keyDown(desk, { code: "AltLeft", key: "Alt", altKey: true });
  fireEvent.keyUp(desk, { code: "AltLeft", key: "Alt" });
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.keyDown(desk, { code: "KeyC", key: "c", metaKey: true });
  fireEvent.keyUp(desk, { code: "KeyC", key: "c", metaKey: true });
  fireEvent.keyUp(desk, META);
  expect(sent).toEqual([
    { kind: "key", code: "AltLeft", key: "Alt", down: true },
    { kind: "key", code: "AltLeft", key: "Alt", down: false },
    ...ctrlTap("KeyC", "c"),
  ]);
});

test("not_mac_keeps_windows_behaviour", () => {
  const { sent, desk } = setup("characters", true, false);
  fireEvent.keyDown(desk, { ...META, metaKey: true });
  fireEvent.keyDown(desk, { code: "KeyC", key: "c", ctrlKey: true });
  fireEvent.keyDown(desk, { code: "Delete", key: "Delete", ctrlKey: true, altKey: true });
  expect(sent).toEqual([
    { kind: "key", code: "MetaLeft", key: "Meta", down: true },
    { kind: "key", code: "KeyC", key: "c", down: true },
    { kind: "key", code: "Delete", key: "Delete", down: true },
  ]);
});
