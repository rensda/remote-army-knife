import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Channel } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, ApiError } from "../api";
import { errorKey } from "../i18n";
import { addressText, vmText } from "../lib/dialogText";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { RdpEvent, RdpInput } from "../types";
import { FramePainter } from "./desktop/canvas";
import { scancodeFor } from "./desktop/scancodes";
import { useDesktopInput, type DesktopInput } from "./desktop/useDesktopInput";
import { focusTab } from "./focusTab";
import { useTargetConfirm } from "./useTargetConfirm";
import { useTabCommand } from "../stores/tabCommands";

/** At most one resize request per this many ms (the server re-activates the session each time). */
const RESIZE_DELAY_MS = 300;
/** Local clipboard check while the tab has focus. */
const CLIPBOARD_POLL_MS = 1000;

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
  }, [painter, tab.id, setDesktop]);

  const endedByUser = useRef(false);

  /** M5: a stored secret never goes to an unconfirmed target without asking. */
  const startRef = useRef<() => void>(() => {});
  const confirm = useTargetConfirm(tab.sessionId, () => startRef.current());

  const connect = useCallback(() => {
    endedByUser.current = false;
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
          update(tab.id, {
            state: "connecting",
            info: { message: undefined, target: addressText(e.address), vm: e.vm ? vmText(e.vm) : undefined },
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
                  // RAK's own question: "interactive" would mark it as the server's text.
                  kind: "password",
                  prompts: [
                    { text: "", echo: true },
                    { text: "", echo: false },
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
            info: { cert: e.cert, size: `${e.width}×${e.height}`, scaled: true, message: undefined, target: addressText(e.address) },
          });
          focusTab(tab.id, () => box.current?.focus(), { wait: false });
          break;
        case "resizable": {
          resizable.current = true;
          update(tab.id, { info: { scaled: false } });
          // Catch up with the tab size: it may have changed while connecting, or the tab
          // connected in the background with the default size.
          const el = box.current;
          if (el && el.clientWidth > 0 && el.clientHeight > 0) {
            api.rdpResize(tab.id, el.clientWidth, el.clientHeight, window.devicePixelRatio || 1).catch(() => {});
          }
          break;
        }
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
          update(tab.id, {
            state: "disconnected",
            info: { message: endedByUser.current ? t("tabmenu.ended") : t("rdp.closed") },
          });
          break;
      }
    };
    const el = box.current;
    api
      .rdpConnect({
        tabId: tab.id,
        sessionId: tab.sessionId,
        quick: tab.target ? { host: tab.target.host, port: tab.target.port, user: tab.target.user ?? null } : null,
        // A tab opened in the background has no size yet: start with a usual one.
        width: el && el.clientWidth > 0 ? el.clientWidth : 1024,
        height: el && el.clientHeight > 0 ? el.clientHeight : 768,
        dpr: window.devicePixelRatio || 1,
        frames,
        events,
        withoutStoredSecret: confirm.withoutStored.current || undefined,
      })
      .catch((err) => {
        update(tab.id, { state: "disconnected" });
        setFailure(err instanceof ApiError ? err.code : "unknown");
        confirm.handle(err);
      });
    // `confirm` is a new object on every render; the two members it uses are stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, tab.sessionId, tab.target, update, t, painter, draw, setDesktop, confirm.handle, confirm.withoutStored]);
  startRef.current = connect;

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

  // Offer new local clipboard text to the server while the tab has focus.
  const clipTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearInterval(clipTimer.current), []);

  const toggleFullscreen = async () => {
    const w = getCurrentWindow();
    await w.setFullscreen(!(await w.isFullscreen().catch(() => false))).catch(() => {});
  };

  // Keyboard/mouse rules shared with VNC; RDP sends characters as unicode and physical keys
  // as scan codes.
  const sendDesktop = useCallback(
    (e: DesktopInput) => {
      switch (e.kind) {
        case "char":
          send({ type: "unicode", ch: e.ch, down: e.down });
          break;
        case "key": {
          const scancode = scancodeFor(e.code);
          if (scancode !== undefined) send({ type: "key", scancode, down: e.down });
          else if ([...e.key].length === 1) send({ type: "unicode", ch: e.key, down: e.down });
          break;
        }
        case "move":
          send({ type: "move", x: e.x, y: e.y });
          break;
        case "button":
          send({ type: "button", button: e.button, down: e.down });
          break;
        case "wheel":
          send({ type: "wheel", delta: e.delta, horizontal: e.horizontal });
          break;
        case "ctrlAltDel":
          send({ type: "ctrlAltDel" });
          break;
        case "releaseAll":
          send({ type: "releaseAll" });
          break;
      }
    },
    [send],
  );

  const input = useDesktopInput({
    send: sendDesktop,
    active: tab.state === "connected",
    mode: "characters",
    box,
    canvas,
    remote,
    onToggleStats: () => setShowStats((s) => !s),
    onToggleFullscreen: () => void toggleFullscreen(),
    onFocus: () => {
      api.rdpClipboardPoll(tab.id).catch(() => {});
      window.clearInterval(clipTimer.current);
      clipTimer.current = window.setInterval(() => api.rdpClipboardPoll(tab.id).catch(() => {}), CLIPBOARD_POLL_MS);
    },
    onBlur: () => window.clearInterval(clipTimer.current),
  });

  useTabCommand(tab.id, (cmd) => {
    if (cmd === "disconnect") {
      endedByUser.current = true;
      api.rdpClose(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
      update(tab.id, { state: "disconnected", info: { message: t("tabmenu.ended") } });
    } else if (cmd === "reconnect" && tab.state === "disconnected") {
      connect();
    } else if (cmd === "fullscreen") {
      void toggleFullscreen();
    } else if (cmd === "ctrlAltDel" && tab.state === "connected") {
      send({ type: "ctrlAltDel" });
    }
  });

  return (
    <div className="rdp-tab">
      <div
        ref={box}
        className="rdp-desktop"
        tabIndex={0}
        role="application"
        aria-label={t("rdp.desktop_label")}
        style={{ cursor: pointerVisible ? "default" : "none" }}
        {...input}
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
      {confirm.dialog}
    </div>
  );
}
