import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent, type WheelEvent } from "react";
import { useTranslation } from "react-i18next";
import { Channel } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { RdpEvent, RdpInput } from "../types";
import { FramePainter, toRemote } from "./rdp/canvas";
import { scancodeFor } from "./rdp/scancodes";

/** At most one resize request per this many ms (the server re-activates the session each time). */
const RESIZE_DELAY_MS = 300;
/** Local clipboard check while the tab has focus. */
const CLIPBOARD_POLL_MS = 1000;
const WHEEL_STEP = 120;
/** Scroll distance per wheel notch (a mouse wheel notch is about 100 px). */
const WHEEL_NOTCH_PX = 100;
const WHEEL_LINE_PX = 40;
const WHEEL_PAGE_PX = 800;

const nextFrame = (cb: () => void) =>
  typeof window.requestAnimationFrame === "function" ? window.requestAnimationFrame(cb) : window.setTimeout(cb, 16);

/** Remote desktop of one RDP tab: canvas, input, dynamic resolution, toolbar. */
export default function RdpTab({ tab }: { tab: Tab }) {
  const { t } = useTranslation();
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const remote = useRef({ w: 0, h: 0 });
  const resizable = useRef(false);
  const painter = useMemo(() => new FramePainter(), []);
  const drawScheduled = useRef(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [pointerVisible, setPointerVisible] = useState(true);
  const unlocked = useVault((s) => s.status.unlocked);
  const update = useTabs((s) => s.update);

  const send = useCallback((e: RdpInput) => api.rdpInput(tab.id, e).catch(() => {}), [tab.id]);
  /** Scan codes the server currently sees pressed; characters sent as unicode, by key. */
  const pressed = useRef(new Set<number>());
  const unicodeDown = useRef(new Map<string, string>());

  const setDesktop = useCallback((w: number, h: number) => {
    remote.current = { w, h };
    if (canvas.current) {
      canvas.current.width = w;
      canvas.current.height = h;
    }
  }, []);

  // Measurement overlay (Ctrl+Shift+F9): drawn frames and MB per second, nothing else.
  const [showStats, setShowStats] = useState(false);
  const [stats, setStats] = useState({ fps: 0, mbps: 0 });
  const counter = useRef({ since: performance.now(), frames: 0, bytes: 0 });

  const draw = useCallback(() => {
    drawScheduled.current = false;
    const ctx = canvas.current?.getContext("2d");
    if (!ctx) return;
    const bytes = painter.flush(ctx, setDesktop);
    if (bytes > 0) api.rdpAck(tab.id, bytes).catch(() => {});
    {
      const c = counter.current;
      c.frames += 1;
      c.bytes += bytes;
      const elapsed = performance.now() - c.since;
      if (elapsed >= 1000) {
        setStats({ fps: Math.round((c.frames * 1000) / elapsed), mbps: c.bytes / elapsed / 1000 });
        counter.current = { since: performance.now(), frames: 0, bytes: 0 };
      }
    }
  }, [painter, tab.id]);

  const connect = useCallback(() => {
    setFailure(null);
    const frames = new Channel<ArrayBuffer>();
    frames.onmessage = (buf) => {
      painter.push(buf);
      if (!drawScheduled.current) {
        drawScheduled.current = true;
        nextFrame(draw);
      }
    };
    const events = new Channel<RdpEvent>();
    const prompts = useSshPrompts.getState();
    events.onmessage = (e) => {
      switch (e.type) {
        case "connecting":
          resizable.current = false;
          update(tab.id, { state: "connecting", info: { message: undefined } });
          break;
        case "certQuestion":
          prompts.push(tab.id, {
            type: "rdpCertQuestion",
            promptId: e.promptId,
            host: e.host,
            port: e.port,
            fingerprint: e.fingerprint,
            oldFingerprint: e.oldFingerprint,
          });
          break;
        case "credentials":
          // Without a user name (quick connect "rdp host", session without user) the
          // prompt asks for both; that password is not saved to the session.
          prompts.push(
            tab.id,
            e.username
              ? {
                  type: "credentials",
                  promptId: e.promptId,
                  kind: "password",
                  prompts: [{ text: "", echo: false }],
                  attempt: e.failed + 1,
                  canSave: tab.sessionId != null,
                }
              : {
                  type: "credentials",
                  promptId: e.promptId,
                  kind: "interactive",
                  name: t("rdp.login_title"),
                  prompts: [
                    { text: t("rdp.login_user"), echo: true },
                    { text: t("rdp.login_password"), echo: false },
                  ],
                  attempt: e.failed + 1,
                  canSave: false,
                },
          );
          break;
        case "connected":
          // The canvas gets its size from the marker in the frame stream (same order as
          // the pixels); this event only updates the status.
          update(tab.id, {
            state: "connected",
            info: { cert: e.cert, size: `${e.width}×${e.height}`, scaled: true, message: undefined },
          });
          box.current?.focus();
          break;
        case "resizable":
          resizable.current = true;
          update(tab.id, { info: { scaled: false } });
          break;
        case "resized":
          update(tab.id, { info: { size: `${e.width}×${e.height}` } });
          break;
        case "pointer":
          setPointerVisible(e.visible);
          break;
        case "error":
          useSshPrompts.getState().clearTab(tab.id);
          update(tab.id, { state: "disconnected" });
          setFailure(e.code);
          break;
        case "closed":
          useSshPrompts.getState().clearTab(tab.id);
          update(tab.id, { state: "disconnected", info: { message: t("rdp.closed") } });
          break;
      }
    };
    const el = box.current;
    api
      .rdpConnect({
        tabId: tab.id,
        sessionId: tab.sessionId,
        quick: tab.target ? { host: tab.target.host, port: tab.target.port, user: tab.target.user ?? null } : null,
        width: el?.clientWidth ?? 1024,
        height: el?.clientHeight ?? 768,
        dpr: window.devicePixelRatio || 1,
        frames,
        events,
      })
      .catch((err) => {
        update(tab.id, { state: "disconnected" });
        setFailure(err instanceof ApiError ? err.code : "unknown");
      });
  }, [tab.id, tab.sessionId, tab.target, update, t, painter, draw, setDesktop]);

  // Connect once; close the session when the tab goes away.
  useEffect(() => {
    connect();
    return () => {
      api.rdpClose(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Follow the tab size (only if the server supports it; otherwise the canvas just scales).
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    let timer: number | undefined;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        // Hidden tabs have no size; resizing them would shrink the remote desktop.
        if (!resizable.current || el.clientWidth <= 0 || el.clientHeight <= 0) return;
        api.rdpResize(tab.id, el.clientWidth, el.clientHeight, window.devicePixelRatio || 1).catch(() => {});
      }, RESIZE_DELAY_MS);
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      window.clearTimeout(timer);
    };
  }, [tab.id]);

  // Nothing may stay pressed on the server when we lose the keyboard.
  const releaseAll = useCallback(() => send({ type: "releaseAll" }), [send]);
  useEffect(() => {
    const onHidden = () => {
      if (document.visibilityState === "hidden") releaseAll();
    };
    document.addEventListener("visibilitychange", onHidden);
    return () => document.removeEventListener("visibilitychange", onHidden);
  }, [releaseAll]);

  // Offer new local clipboard text to the server while the tab has focus.
  const clipTimer = useRef<number | undefined>(undefined);
  const onFocus = () => {
    api.rdpClipboardPoll(tab.id).catch(() => {});
    window.clearInterval(clipTimer.current);
    clipTimer.current = window.setInterval(() => api.rdpClipboardPoll(tab.id).catch(() => {}), CLIPBOARD_POLL_MS);
  };
  const onBlur = () => {
    window.clearInterval(clipTimer.current);
    unicodeDown.current.clear();
    pressed.current.clear();
    releaseAll();
  };
  useEffect(() => () => window.clearInterval(clipTimer.current), []);

  const toggleFullscreen = async () => {
    const w = getCurrentWindow();
    await w.setFullscreen(!(await w.isFullscreen().catch(() => false))).catch(() => {});
  };

  const key = (e: KeyboardEvent, down: boolean) => {
    // The remote desktop owns the keyboard: app shortcuts (Ctrl+W, Ctrl+L, Ctrl+Tab …)
    // must not fire while it has focus.
    e.stopPropagation();
    if (e.ctrlKey && e.shiftKey && e.code === "F9") {
      e.preventDefault();
      if (down) setShowStats((s) => !s);
      return;
    }
    if (e.code === "F11" || e.key === "F11") {
      e.preventDefault();
      if (down) void toggleFullscreen();
      return;
    }
    e.preventDefault();
    if (tab.state !== "connected") return;
    const altGr = e.getModifierState("AltGraph");
    // Ctrl+Alt+Del always goes to the local Windows; like mstsc, Ctrl+Alt+End stands in.
    if (e.code === "End" && e.ctrlKey && e.altKey && !altGr) {
      if (down) send({ type: "ctrlAltDel" });
      return;
    }
    // A character sent as unicode goes up as the same character, even if Shift or AltGr
    // was released first and the key now reports another one.
    const charKey = e.code || e.key;
    if (!down) {
      const ch = unicodeDown.current.get(charKey);
      if (ch !== undefined) {
        unicodeDown.current.delete(charKey);
        send({ type: "unicode", ch, down: false });
        return;
      }
    }
    // AltGr arrives from Windows as Ctrl + AltRight. Its character goes out as unicode, so
    // the server must not keep the fake Ctrl pressed nor see AltRight at all.
    if (e.key === "AltGraph") {
      if (down && pressed.current.has(0x1d)) {
        pressed.current.delete(0x1d);
        send({ type: "key", scancode: 0x1d, down: false });
      }
      return;
    }
    // Dead keys (^, ´, `) wait for the composed character; IME composition is not ours.
    if (e.key === "Dead" || e.nativeEvent.isComposing) return;
    // Printable characters as unicode: independent of the server's keyboard layout
    // (umlauts, AltGr characters). Shortcuts with Ctrl/Alt/Win and special keys keep their
    // scan codes, so Ctrl+C and friends work as on a local keyboard.
    const printable = [...e.key].length === 1 && e.key !== " ";
    if (down && printable && (altGr || (!e.ctrlKey && !e.altKey && !e.metaKey))) {
      unicodeDown.current.set(charKey, e.key);
      send({ type: "unicode", ch: e.key, down: true });
      return;
    }
    const scancode = scancodeFor(e.code);
    if (scancode !== undefined) {
      if (down) pressed.current.add(scancode);
      else pressed.current.delete(scancode);
      send({ type: "key", scancode, down });
    } else if (printable) {
      send({ type: "unicode", ch: e.key, down });
    }
  };

  const position = (e: PointerEvent | WheelEvent) => {
    const r = canvas.current?.getBoundingClientRect();
    if (!r || remote.current.w === 0) return null;
    return toRemote(e.clientX, e.clientY, r, remote.current.w, remote.current.h);
  };

  const onPointerMove = (e: PointerEvent) => {
    const p = position(e);
    if (p && tab.state === "connected") send({ type: "move", ...p });
  };

  const onPointerButton = (e: PointerEvent, down: boolean) => {
    if (tab.state !== "connected") return;
    if (down) {
      box.current?.focus();
      try {
        (e.target as Element).setPointerCapture?.(e.pointerId);
      } catch {
        // not capturable (synthetic event)
      }
    }
    const p = position(e);
    if (p) send({ type: "move", ...p });
    send({ type: "button", button: e.button, down });
  };

  // Wheel: one notch (120 units) per WHEEL_NOTCH_PX of scroll distance, so touchpads with
  // many small deltas scroll as far as a mouse wheel does.
  const wheelAcc = useRef({ x: 0, y: 0 });
  const onWheel = (e: WheelEvent) => {
    if (tab.state !== "connected") return;
    const unit = e.deltaMode === 1 ? WHEEL_LINE_PX : e.deltaMode === 2 ? WHEEL_PAGE_PX : 1;
    const acc = wheelAcc.current;
    acc.y += e.deltaY * unit;
    acc.x += e.deltaX * unit;
    while (Math.abs(acc.y) >= WHEEL_NOTCH_PX) {
      const dir = Math.sign(acc.y);
      send({ type: "wheel", delta: -dir * WHEEL_STEP, horizontal: false });
      acc.y -= dir * WHEEL_NOTCH_PX;
    }
    while (Math.abs(acc.x) >= WHEEL_NOTCH_PX) {
      const dir = Math.sign(acc.x);
      send({ type: "wheel", delta: dir * WHEEL_STEP, horizontal: true });
      acc.x -= dir * WHEEL_NOTCH_PX;
    }
  };

  return (
    <div className="rdp-tab">
      <div className="rdp-toolbar">
        <button
          onClick={() => send({ type: "ctrlAltDel" })}
          disabled={tab.state !== "connected"}
          title={t("rdp.cad_hint")}
        >
          {t("rdp.send_cad")}
        </button>
        <button onClick={() => void toggleFullscreen()}>{t("rdp.fullscreen")}</button>
      </div>
      <div
        ref={box}
        className="rdp-desktop"
        tabIndex={0}
        role="application"
        aria-label={t("rdp.desktop_label")}
        style={{ cursor: pointerVisible ? "default" : "none" }}
        onKeyDown={(e) => key(e, true)}
        onKeyUp={(e) => key(e, false)}
        onFocus={onFocus}
        onBlur={onBlur}
        onPointerMove={onPointerMove}
        onPointerDown={(e) => onPointerButton(e, true)}
        onPointerUp={(e) => onPointerButton(e, false)}
        onWheel={onWheel}
        onContextMenu={(e) => e.preventDefault()}
      >
        <canvas ref={canvas} className="rdp-canvas" />
        {showStats && (
          <div className="rdp-stats" data-testid="rdp-stats">
            {stats.fps} fps · {stats.mbps.toFixed(1)} MB/s
          </div>
        )}
      </div>
      {tab.state === "disconnected" && (
        <div className="terminal-overlay">
          <p>{failure ? t(errorKey(failure)) : (tab.info?.message ?? t("terminal.disconnected"))}</p>
          {unlocked ? (
            <button className="primary" onClick={connect}>
              {t("terminal.reconnect")}
            </button>
          ) : (
            <p className="muted">{t("terminal.unlock_to_reconnect")}</p>
          )}
        </div>
      )}
      {tab.state === "connecting" && <div className="terminal-connecting muted">{t("terminal.connecting")}</div>}
    </div>
  );
}
