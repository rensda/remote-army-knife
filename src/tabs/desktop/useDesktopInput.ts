import { useCallback, useEffect, useRef, type KeyboardEvent, type PointerEvent, type RefObject, type WheelEvent } from "react";
import { toRemote } from "./canvas";

/**
 * Keyboard and mouse of a remote desktop (RDP, VNC), as protocol-neutral events.
 * - "characters": printable characters go out as characters (independent of the server's
 *   keyboard layout); AltGr releases the fake Ctrl Windows adds; dead keys wait for the
 *   composed character. Shortcuts with Ctrl/Alt/Win and special keys are physical keys.
 * - "physical": every key as a physical key (QEMU VNC: the guest's layout decides).
 * In both modes: Ctrl+Alt+End = Ctrl+Alt+Del, F11 = fullscreen, Ctrl+Shift+F9 = overlay,
 * app shortcuts never fire while the desktop has the keyboard, losing focus releases all.
 */
export type DesktopInput =
  | { kind: "char"; ch: string; code: string; down: boolean }
  | { kind: "key"; code: string; key: string; down: boolean }
  | { kind: "move"; x: number; y: number }
  | { kind: "button"; button: number; down: boolean }
  | { kind: "wheel"; delta: number; horizontal: boolean }
  | { kind: "ctrlAltDel" }
  | { kind: "releaseAll" };

export type InputMode = "characters" | "physical";

const WHEEL_STEP = 120;
/** Scroll distance per wheel notch (a mouse wheel notch is about 100 px). */
const WHEEL_NOTCH_PX = 100;
const WHEEL_LINE_PX = 40;
const WHEEL_PAGE_PX = 800;

interface Options {
  send: (e: DesktopInput) => void;
  /** Connected and input allowed (not view-only). */
  active: boolean;
  mode: InputMode;
  box: RefObject<HTMLDivElement | null>;
  canvas: RefObject<HTMLCanvasElement | null>;
  /** Remote desktop size in pixels. */
  remote: RefObject<{ w: number; h: number }>;
  onToggleStats: () => void;
  onToggleFullscreen: () => void;
  onFocus?: () => void;
  onBlur?: () => void;
}

export function useDesktopInput(o: Options) {
  const { send, active, mode } = o;
  /** Physical keys the server sees pressed (by code); characters sent, by key. */
  const pressed = useRef(new Set<string>());
  const charsDown = useRef(new Map<string, string>());
  const wheelAcc = useRef({ x: 0, y: 0 });

  const releaseAll = useCallback(() => {
    pressed.current.clear();
    charsDown.current.clear();
    if (active) send({ kind: "releaseAll" });
  }, [send, active]);

  useEffect(() => {
    const onHidden = () => {
      if (document.visibilityState === "hidden") releaseAll();
    };
    document.addEventListener("visibilitychange", onHidden);
    return () => document.removeEventListener("visibilitychange", onHidden);
  }, [releaseAll]);

  const key = (e: KeyboardEvent, down: boolean) => {
    // The remote desktop owns the keyboard: app shortcuts must not fire.
    e.stopPropagation();
    if (e.ctrlKey && e.shiftKey && e.code === "F9") {
      e.preventDefault();
      if (down) o.onToggleStats();
      return;
    }
    if (e.code === "F11" || e.key === "F11") {
      e.preventDefault();
      if (down) o.onToggleFullscreen();
      return;
    }
    e.preventDefault();
    if (!active) return;
    const altGr = e.getModifierState("AltGraph");
    // Ctrl+Alt+Del always goes to the local Windows; like mstsc, Ctrl+Alt+End stands in.
    if (e.code === "End" && e.ctrlKey && e.altKey && !altGr) {
      if (down) send({ kind: "ctrlAltDel" });
      return;
    }
    const keyId = e.code || e.key;
    const physical = (d: boolean) => {
      if (d) pressed.current.add(keyId);
      else pressed.current.delete(keyId);
      send({ kind: "key", code: e.code, key: e.key, down: d });
    };
    // AltGr arrives from Windows as Ctrl + AltRight: the fake Ctrl must not stay pressed
    // on the server, or it sees Ctrl+AltGr.
    const releaseFakeCtrl = () => {
      if (pressed.current.has("ControlLeft")) {
        pressed.current.delete("ControlLeft");
        send({ kind: "key", code: "ControlLeft", key: "Control", down: false });
      }
    };
    if (mode === "physical") {
      if (e.nativeEvent.isComposing) return;
      if (e.key === "AltGraph" && down) releaseFakeCtrl();
      physical(down);
      return;
    }
    // A character goes up as the same character, even if Shift/AltGr was released first.
    if (!down) {
      const ch = charsDown.current.get(keyId);
      if (ch !== undefined) {
        charsDown.current.delete(keyId);
        send({ kind: "char", ch, code: e.code, down: false });
        return;
      }
    }
    // Characters mode: the server does not see AltRight at all; the character follows.
    if (e.key === "AltGraph") {
      if (down) releaseFakeCtrl();
      return;
    }
    if (e.key === "Dead" || e.nativeEvent.isComposing) return;
    const printable = [...e.key].length === 1 && e.key !== " ";
    if (down && printable && (altGr || (!e.ctrlKey && !e.altKey && !e.metaKey))) {
      charsDown.current.set(keyId, e.key);
      send({ kind: "char", ch: e.key, code: e.code, down: true });
      return;
    }
    physical(down);
  };

  const position = (e: PointerEvent | WheelEvent) => {
    const r = o.canvas.current?.getBoundingClientRect();
    const size = o.remote.current;
    if (!r || !size || size.w === 0) return null;
    return toRemote(e.clientX, e.clientY, r, size.w, size.h);
  };

  const pointerButton = (e: PointerEvent, down: boolean) => {
    if (down) {
      o.box.current?.focus();
      try {
        (e.target as Element).setPointerCapture?.(e.pointerId);
      } catch {
        // not capturable (synthetic event)
      }
    }
    if (!active) return;
    const p = position(e);
    if (p) send({ kind: "move", ...p });
    send({ kind: "button", button: e.button, down });
  };

  return {
    onKeyDown: (e: KeyboardEvent) => key(e, true),
    onKeyUp: (e: KeyboardEvent) => key(e, false),
    onPointerMove: (e: PointerEvent) => {
      const p = position(e);
      if (p && active) send({ kind: "move", ...p });
    },
    onPointerDown: (e: PointerEvent) => pointerButton(e, true),
    onPointerUp: (e: PointerEvent) => pointerButton(e, false),
    // One notch (120 units) per WHEEL_NOTCH_PX of scroll distance, so touchpads with many
    // small deltas scroll as far as a mouse wheel does.
    onWheel: (e: WheelEvent) => {
      if (!active) return;
      const unit = e.deltaMode === 1 ? WHEEL_LINE_PX : e.deltaMode === 2 ? WHEEL_PAGE_PX : 1;
      const acc = wheelAcc.current;
      acc.y += e.deltaY * unit;
      acc.x += e.deltaX * unit;
      while (Math.abs(acc.y) >= WHEEL_NOTCH_PX) {
        const dir = Math.sign(acc.y);
        send({ kind: "wheel", delta: -dir * WHEEL_STEP, horizontal: false });
        acc.y -= dir * WHEEL_NOTCH_PX;
      }
      while (Math.abs(acc.x) >= WHEEL_NOTCH_PX) {
        const dir = Math.sign(acc.x);
        send({ kind: "wheel", delta: dir * WHEEL_STEP, horizontal: true });
        acc.x -= dir * WHEEL_NOTCH_PX;
      }
    },
    onFocus: () => o.onFocus?.(),
    onBlur: () => {
      o.onBlur?.();
      releaseAll();
    },
    onContextMenu: (e: { preventDefault: () => void }) => e.preventDefault(),
  };
}
