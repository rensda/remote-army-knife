import { useRef } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { useDesktopInput, type DesktopInput, type InputMode } from "./useDesktopInput";

function Harness({ send, mode = "characters", active = true }: { send: (e: DesktopInput) => void; mode?: InputMode; active?: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const remote = useRef({ w: 100, h: 50 });
  const h = useDesktopInput({ send, mode, active, box, canvas, remote, onToggleStats: () => {}, onToggleFullscreen: () => {} });
  return (
    <div ref={box} aria-label="desk" tabIndex={0} {...h}>
      <canvas ref={canvas} />
    </div>
  );
}

function setup(mode: InputMode = "characters", active = true) {
  const sent: DesktopInput[] = [];
  render(<Harness send={(e) => sent.push(e)} mode={mode} active={active} />);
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
