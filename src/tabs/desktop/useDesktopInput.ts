import { useCallback, useEffect, useRef, type KeyboardEvent, type PointerEvent, type RefObject, type WheelEvent } from "react";
import { isAppShortcut } from "../../lib/appMenu";
import { isMac } from "../../lib/platform";
import { toRemote } from "./canvas";

/**
 * Keyboard and mouse of a remote desktop (RDP, VNC), as protocol-neutral events.
 * - "characters": printable characters go out as characters (independent of the server's
 *   keyboard layout); AltGr releases the fake Ctrl Windows adds; dead keys wait for the
 *   composed character. Shortcuts with Ctrl/Alt/Win and special keys are physical keys.
 * - "physical": every key as a physical key (QEMU VNC: the guest's layout decides).
 * In both modes: Ctrl+Alt+End = Ctrl+Alt+Del, F11 = fullscreen, Ctrl+Shift+F9 = overlay,
 * app shortcuts never fire while the desktop has the keyboard, losing focus releases all.
 * macOS: ⌘C/V/X/A/Z/F are Ctrl+C/V/X/A/Z/F, ⌘ alone (pressed and released) is the Windows
 * key, other ⌘ combinations stay local (the native menu still sees ⌘Q/⌘H/⌘M); ⌃⌥⌦ is
 * Ctrl+Alt+Del. In characters mode ⌥ is like AltGr (its characters go out as characters);
 * Alt reaches the server only with a key that types nothing (⌥Tab, ⌥F4).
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
/** macOS: ⌘ plus one of these (by the character on the key) is the Ctrl shortcut on the server. */
const MAC_CTRL_KEYS = new Set(["c", "v", "x", "a", "z", "f"]);
const MODIFIER_KEYS = new Set(["Shift", "Control", "Alt", "AltGraph", "Meta", "CapsLock"]);

/**
 * macOS: how long "⌘ alone" waits before it goes out as the Windows key. ⌘Tab looks the same
 * to the page (macOS keeps the Tab), only the app losing focus right after tells them apart.
 */
export const META_ALONE_DELAY_MS = 250;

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
  /** The desktop has the keyboard: focused, in the focused window. May repeat without `onBlur`. */
  onFocus?: () => void;
  /** The desktop or its window lost the focus. May repeat. */
  onBlur?: () => void;
  /** macOS rules for ⌘ and ⌥ (default: detected from the platform). */
  mac?: boolean;
}

export function useDesktopInput(o: Options) {
  const { send, active, mode } = o;
  const mac = o.mac ?? isMac();
  /** Physical keys the server sees pressed (by code); characters sent, by key. */
  const pressed = useRef(new Set<string>());
  const charsDown = useRef(new Map<string, string>());
  const wheelAcc = useRef({ x: 0, y: 0 });
  /** macOS: ⌘ held with no other key yet (by code); it becomes the Windows key on release. */
  const metaPending = useRef<string | null>(null);
  /** macOS: "⌘ alone" released, the Windows key waits for META_ALONE_DELAY_MS. */
  const metaTimer = useRef<{ id: number; fire: () => void } | null>(null);
  /** macOS: keys taken by a ⌘ combination, their keyup stays local too. */
  const swallowed = useRef(new Set<string>());
  /** macOS characters mode: ⌥ held but not sent (by code). */
  const altPending = useRef<string | null>(null);
  const callbacks = useRef(o);
  callbacks.current = o;

  const releaseAll = useCallback(() => {
    if (metaTimer.current) window.clearTimeout(metaTimer.current.id);
    metaTimer.current = null;
    pressed.current.clear();
    charsDown.current.clear();
    metaPending.current = null;
    swallowed.current.clear();
    altPending.current = null;
    if (active) send({ kind: "releaseAll" });
  }, [send, active]);

  // WebKit (WKWebView, WebKitGTK) keeps the element focused when its window loses the focus: only
  // `blur` fires, not the `focusout` React's onBlur needs, and a `focus()` call in a window
  // without the focus fires `focusin`. So the window's own focus counts as well.
  useEffect(() => {
    const onWindowBlur = () => callbacks.current.onBlur?.();
    const onWindowFocus = () => {
      const { box, onFocus } = callbacks.current;
      if (box.current && document.activeElement === box.current) onFocus?.();
    };
    window.addEventListener("blur", onWindowBlur);
    window.addEventListener("focus", onWindowFocus);
    return () => {
      window.removeEventListener("blur", onWindowBlur);
      window.removeEventListener("focus", onWindowFocus);
    };
  }, []);

  useEffect(() => {
    const onHidden = () => {
      if (document.visibilityState === "hidden") releaseAll();
    };
    document.addEventListener("visibilitychange", onHidden);
    // Switching apps (⌘Tab) blurs only the window in WKWebView, not the focused element:
    // without this a ⌘ pressed before the switch counted as "⌘ alone" when its keyup came back.
    window.addEventListener("blur", releaseAll);
    return () => {
      document.removeEventListener("visibilitychange", onHidden);
      window.removeEventListener("blur", releaseAll);
      if (metaTimer.current) window.clearTimeout(metaTimer.current.id);
    };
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
    // macOS: ⌘ with a character key the server does not get (⌘Q, ⌘H, ⌥⌘H, ⌘M) keeps its
    // default, so WKWebView hands it to the native menu. ⌘C/V/X/A/Z/F stay prevented (else
    // the Edit menu copies/pastes locally too), as do ⌘ + keys that type nothing (⌘↓ scrolls).
    // The native menu owns ⌘L, ⌘⇧B and ⌘, (app shortcuts): those stay prevented, so they reach
    // neither the menu nor the app. They still go through the ⌘ bookkeeping below (no Windows key).
    const menuKey =
      mac && !isAppShortcut(e) && e.metaKey && [...e.key].length === 1 && e.key !== " " && !MAC_CTRL_KEYS.has(e.key.toLowerCase());
    if (!menuKey) e.preventDefault();
    if (!active) return;
    const altGr = e.getModifierState("AltGraph");
    // Ctrl+Alt+Del always goes to the local Windows; like mstsc, Ctrl+Alt+End stands in.
    // (A Mac's ⌥ may report AltGraph; there it is still Alt.)
    if (e.code === "End" && e.ctrlKey && e.altKey && (mac || !altGr)) {
      if (down) send({ kind: "ctrlAltDel" });
      return;
    }
    // A Mac keyboard has no Ctrl+Alt+Del of its own: ⌃⌥⌦ (fn+⌃⌥⌫) sends it.
    if (mac && e.code === "Delete" && e.ctrlKey && e.altKey) {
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
    if (mac) {
      // A key right after "⌘ alone": the Windows key goes out first, in order.
      if (down && metaTimer.current) {
        window.clearTimeout(metaTimer.current.id);
        const t = metaTimer.current;
        metaTimer.current = null;
        t.fire();
      }
      if (e.key === "Meta") {
        if (down) metaPending.current = keyId;
        else if (metaPending.current === keyId) {
          metaPending.current = null;
          const fire = () => {
            send({ kind: "key", code: keyId, key: "Meta", down: true });
            send({ kind: "key", code: keyId, key: "Meta", down: false });
          };
          // ⌘Tab: the window blurs (releaseAll cancels) or has lost focus by then.
          const id = window.setTimeout(() => {
            metaTimer.current = null;
            if (document.hasFocus()) fire();
          }, META_ALONE_DELAY_MS);
          metaTimer.current = { id, fire };
        }
        return;
      }
      if (down) {
        metaPending.current = null;
        // macOS drops the keyup of keys released while ⌘ is held: a stale entry goes here.
        swallowed.current.delete(keyId);
        if (e.metaKey && !MODIFIER_KEYS.has(e.key)) {
          swallowed.current.add(keyId);
          if (MAC_CTRL_KEYS.has(e.key.toLowerCase())) {
            // Tapped in one go: the keyup may never come while ⌘ is held.
            const ctrlHeld = pressed.current.has("ControlLeft") || pressed.current.has("ControlRight");
            if (!ctrlHeld) send({ kind: "key", code: "ControlLeft", key: "Control", down: true });
            send({ kind: "key", code: e.code, key: e.key, down: true });
            send({ kind: "key", code: e.code, key: e.key, down: false });
            if (!ctrlHeld) send({ kind: "key", code: "ControlLeft", key: "Control", down: false });
          }
          return;
        }
      } else if (swallowed.current.delete(keyId)) {
        return;
      }
    }
    if (mode === "physical") {
      if (e.nativeEvent.isComposing) return;
      if (!mac && e.key === "AltGraph" && down) releaseFakeCtrl();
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
      if (down && !mac) releaseFakeCtrl();
      return;
    }
    // ⌥ waits: it goes to the server only with a key that types nothing (⌥Tab, ⌥F4).
    if (mac && e.key === "Alt") {
      if (down) altPending.current = keyId;
      else {
        altPending.current = null;
        if (pressed.current.has(keyId)) physical(false);
      }
      return;
    }
    if (e.key === "Dead" || e.nativeEvent.isComposing) return;
    const printable = [...e.key].length === 1 && e.key !== " ";
    const macOption = mac && e.altKey && !e.ctrlKey && !e.metaKey;
    const alt = altPending.current;
    if (down && printable && (altGr || macOption || (!e.ctrlKey && !e.altKey && !e.metaKey))) {
      // ⌥ already sent for an earlier ⌥Tab: the server must not see Alt with the character.
      if (mac && alt && pressed.current.has(alt)) {
        pressed.current.delete(alt);
        send({ kind: "key", code: alt, key: "Alt", down: false });
      }
      charsDown.current.set(keyId, e.key);
      send({ kind: "char", ch: e.key, code: e.code, down: true });
      return;
    }
    if (mac && down && e.altKey && alt && !pressed.current.has(alt) && !MODIFIER_KEYS.has(e.key)) {
      pressed.current.add(alt);
      send({ kind: "key", code: alt, key: "Alt", down: true });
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
      // ⌘-click: releasing ⌘ afterwards is not the Windows key.
      metaPending.current = null;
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
      // ⌘+wheel: releasing ⌘ afterwards is not the Windows key.
      metaPending.current = null;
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
    onFocus: () => {
      if (document.hasFocus()) o.onFocus?.();
    },
    onBlur: () => {
      o.onBlur?.();
      releaseAll();
    },
    onContextMenu: (e: { preventDefault: () => void }) => e.preventDefault(),
  };
}
