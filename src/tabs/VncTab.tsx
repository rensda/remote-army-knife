import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Channel } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, ApiError } from "../api";
import { focusTab } from "./focusTab";
import { useTargetConfirm } from "./useTargetConfirm";
import InsecureWarningDialog from "../dialogs/InsecureWarningDialog";
import { errorKey } from "../i18n";
import { addressText } from "../lib/dialogText";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import {
  DEFAULT_OPTIONS,
  sameAddress,
  type ConnAddress,
  type SessionOptions,
  type SshEvent,
  type VncEvent,
  type VncInput,
} from "../types";
import { FramePainter } from "./desktop/canvas";
import { keysymFor, keysymForChar } from "./desktop/keysyms";
import { scancodeFor } from "./desktop/scancodes";
import { useDesktopInput, type DesktopInput, type InputMode } from "./desktop/useDesktopInput";
import { useTabCommand } from "../stores/tabCommands";

/** Local clipboard check while the tab has focus. */
const CLIPBOARD_POLL_MS = 1000;

const nextFrame = (cb: () => void) =>
  typeof window.requestAnimationFrame === "function" ? window.requestAnimationFrame(cb) : window.setTimeout(cb, 16);

/** Remote screen of one VNC tab: warning (no tunnel), canvas, input, toolbar. */
export default function VncTab({ tab }: { tab: Tab }) {
  const { t } = useTranslation();
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const remote = useRef({ w: 0, h: 0 });
  const painter = useMemo(() => new FramePainter(), []);
  const drawScheduled = useRef(false);
  const [options, setOptions] = useState<SessionOptions | null>(null);
  /** Where the user confirmed the "unencrypted" question in this tab. */
  const acknowledged = useRef<ConnAddress | null>(null);
  const started = useRef(false);
  /** The tab was closed. */
  const gone = useRef(false);
  /** The "unencrypted" question is open, for this address. */
  const [warning, setWarning] = useState<ConnAddress | null>(null);
  const [mode, setMode] = useState<InputMode>("characters");
  const [failure, setFailure] = useState<string | null>(null);
  const [showStats, setShowStats] = useState(false);
  const [stats, setStats] = useState({ fps: 0, mbps: 0 });
  const counter = useRef({ since: performance.now(), frames: 0, bytes: 0 });
  const unlocked = useVault((s) => s.status.unlocked);
  const update = useTabs((s) => s.update);
  const viewOnly = options?.vncViewOnly ?? false;
  /** The options of the current (re)connect; read fresh from the vault every time. */
  const current = useRef<SessionOptions>(DEFAULT_OPTIONS);

  const send = useCallback((e: VncInput) => api.vncInput(tab.id, e).catch(() => {}), [tab.id]);

  const setDesktop = useCallback((w: number, h: number) => {
    remote.current = { w, h };
    if (canvas.current) {
      canvas.current.width = w;
      canvas.current.height = h;
    }
  }, []);

  const draw = useCallback(() => {
    drawScheduled.current = false;
    const ctx = canvas.current?.getContext("2d");
    if (!ctx) return;
    const bytes = painter.flush(ctx, setDesktop);
    if (bytes > 0) api.vncAck(tab.id, bytes).catch(() => {});
    const c = counter.current;
    c.frames += 1;
    c.bytes += bytes;
    const elapsed = performance.now() - c.since;
    if (elapsed >= 1000) {
      setStats({ fps: Math.round((c.frames * 1000) / elapsed), mbps: c.bytes / elapsed / 1000 });
      counter.current = { since: performance.now(), frames: 0, bytes: 0 };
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
    const prompts = useSshPrompts.getState();
    const events = new Channel<VncEvent>();
    events.onmessage = (e) => {
      switch (e.type) {
        case "connecting":
          setMode("characters");
          update(tab.id, {
            state: "connecting",
            info: {
              message: undefined,
              target: addressText(e.address),
              tunnelTarget: e.tunnel ? addressText(e.tunnel) : undefined,
            },
          });
          break;
        case "credentials":
          prompts.push(tab.id, {
            type: "credentials",
            promptId: e.promptId,
            kind: "password",
            // Mac sign-in: a user field (pre-filled, editable) before the password.
            prompts:
              e.username != null
                ? [
                    { text: "", echo: true },
                    { text: "", echo: false },
                  ]
                : [{ text: "", echo: false }],
            defaults: e.username != null ? [e.username, ""] : undefined,
            attempt: e.failed + 1,
            canSave: tab.sessionId != null,
          });
          break;
        case "connected": {
          // The core says whether (and through which session) it really tunnelled.
          update(tab.id, {
            state: "connected",
            info: {
              size: `${e.width}×${e.height}`,
              tunnel: e.tunnel ?? undefined,
              viewOnly: current.current.vncViewOnly ?? false,
              message: undefined,
            },
          });
          focusTab(tab.id, () => box.current?.focus(), { wait: false });
          break;
        }
        case "keyboard":
          setMode(e.physical ? "physical" : "characters");
          break;
        case "resized":
          update(tab.id, { info: { size: `${e.width}×${e.height}` } });
          break;
        case "error":
          // The tunnel's changed key has a dialog of its own (below), which stays.
          if (e.code !== "ssh.host_key_changed") useSshPrompts.getState().clearTab(tab.id);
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
    // The SSH login of the tunnel asks through the usual password and changed-key dialogs (a new
    // host key is asked by the core itself).
    const tunnelEvents = new Channel<SshEvent>();
    tunnelEvents.onmessage = (e) => {
      if (e.type === "credentials") prompts.push(tab.id, e);
      if (e.type === "hostKeyChanged") prompts.push(tab.id, { ...e, tunnelSessionId: current.current.vncTunnel });
    };
    api
      .vncConnect({
        tabId: tab.id,
        sessionId: tab.sessionId,
        quick: tab.target ? { host: tab.target.host, port: tab.target.port, user: null } : null,
        frames,
        events,
        tunnelEvents,
        withoutStoredSecret: confirm.withoutStored.current || undefined,
        acknowledged: acknowledged.current ?? undefined,
      })
      .catch((err) => {
        update(tab.id, { state: "disconnected" });
        // The session was changed after the warning named its address: warn again, with the new one.
        if (err instanceof ApiError && err.code === "session.insecure_unconfirmed") {
          startRef.current();
          return;
        }
        setFailure(err instanceof ApiError ? err.code : "unknown");
        confirm.handle(err);
      });
    // `confirm` is a new object on every render; the two members it uses are stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, tab.sessionId, tab.target, update, t, painter, draw, confirm.handle, confirm.withoutStored]);

  /**
   * (Re)connect with the session's current settings: the user may have changed the tunnel,
   * target or view-only mode meanwhile. Spec 7: without a tunnel, warn before the first
   * connection (per stored session and address; the core counts a confirmation for nowhere else).
   */
  const start = useCallback(async () => {
    let o = DEFAULT_OPTIONS;
    let to: ConnAddress = tab.target ?? { host: tab.title, port: 5900 };
    let confirmed = false;
    if (tab.sessionId) {
      try {
        const d = await api.sessionGet(tab.sessionId);
        o = d.options;
        to = { host: d.host, port: d.port };
        confirmed = d.personal.insecureAck || sameAddress(acknowledged.current, to);
      } catch (e) {
        if (gone.current) return;
        update(tab.id, { state: "disconnected" });
        setFailure(e instanceof ApiError ? e.code : "unknown");
        return;
      }
      // Reading waits for a save to a slow share: a connect after vncClose would have no tab.
      if (gone.current) return;
    }
    current.current = o;
    setOptions(o);
    const tunnelId = o.vncTunnel ?? null;
    const name = tunnelId ? (useVault.getState().tree.sessions.find((s) => s.id === tunnelId)?.name ?? "SSH") : undefined;
    update(tab.id, { info: { tunnel: name, tunnelTarget: undefined, viewOnly: o.vncViewOnly ?? false } });
    if (!tunnelId && !confirmed) {
      setWarning(to);
      return;
    }
    connect();
  }, [tab.id, tab.sessionId, tab.target, tab.title, connect, update]);

  startRef.current = () => void start();

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void start();
  }, [start]);

  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
      api.vncClose(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
    };
  }, [tab.id]);

  const confirmInsecure = (shown: ConnAddress) => {
    setWarning(null);
    if (tab.sessionId) {
      acknowledged.current = shown;
      // may ask the team-upgrade question (save-problem dialog)
      const id = tab.sessionId;
      useVault
        .getState()
        .mutate(() => api.sessionAckInsecure(id, shown))
        .catch(() => {});
    }
    connect();
  };

  const cancelInsecure = () => {
    setWarning(null);
    setFailure(null);
    update(tab.id, { state: "disconnected", info: { message: t("telnet.not_connected") } });
  };

  const clipTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearInterval(clipTimer.current), []);

  const toggleFullscreen = async () => {
    const w = getCurrentWindow();
    await w.setFullscreen(!(await w.isFullscreen().catch(() => false))).catch(() => {});
  };

  // Keyboard/mouse rules shared with RDP; VNC sends keysyms plus the physical scan code
  // (the core uses the scan code on QEMU servers).
  const sendDesktop = useCallback(
    (e: DesktopInput) => {
      switch (e.kind) {
        case "char":
          send({ type: "key", keysym: keysymForChar(e.ch), scancode: scancodeFor(e.code) ?? 0, down: e.down });
          break;
        case "key": {
          const keysym = keysymFor(e.key, e.code) ?? 0;
          const scancode = scancodeFor(e.code) ?? 0;
          if (keysym || scancode) send({ type: "key", keysym, scancode, down: e.down });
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
    active: tab.state === "connected" && !viewOnly,
    mode,
    box,
    canvas,
    remote,
    onToggleStats: () => setShowStats((s) => !s),
    onToggleFullscreen: () => void toggleFullscreen(),
    onFocus: () => {
      if (viewOnly) return;
      api.vncClipboardPoll(tab.id).catch(() => {});
      window.clearInterval(clipTimer.current);
      clipTimer.current = window.setInterval(() => api.vncClipboardPoll(tab.id).catch(() => {}), CLIPBOARD_POLL_MS);
    },
    onBlur: () => window.clearInterval(clipTimer.current),
  });

  useTabCommand(tab.id, (cmd) => {
    if (cmd === "disconnect") {
      endedByUser.current = true;
      api.vncClose(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
      update(tab.id, { state: "disconnected", info: { message: t("tabmenu.ended") } });
    } else if (cmd === "reconnect" && tab.state === "disconnected") {
      void start();
    } else if (cmd === "fullscreen") {
      void toggleFullscreen();
    } else if (cmd === "ctrlAltDel" && tab.state === "connected") {
      send({ type: "ctrlAltDel" });
    }
  });

  return (
    <div className="rdp-tab">
      <div ref={box} className="rdp-desktop" tabIndex={0} role="application" aria-label={t("rdp.desktop_label")} {...input}>
        <canvas ref={canvas} className="rdp-canvas" />
        {showStats && (
          <div className="rdp-stats" data-testid="rdp-stats">
            {stats.fps} fps · {stats.mbps.toFixed(1)} MB/s
          </div>
        )}
      </div>
      {tab.state === "disconnected" && !warning && (
        <div className="terminal-overlay">
          <p>{failure ? t(errorKey(failure)) : (tab.info?.message ?? t("terminal.disconnected"))}</p>
          {unlocked ? (
            <button className="primary" onClick={() => void start()}>
              {t("terminal.reconnect")}
            </button>
          ) : (
            <p className="muted">{t("terminal.unlock_to_reconnect")}</p>
          )}
        </div>
      )}
      {tab.state === "connecting" && <div className="terminal-connecting muted">{t("terminal.connecting")}</div>}
      {confirm.dialog}
      {warning && (
        <InsecureWarningDialog
          protocol="vnc"
          target={addressText(warning)}
          onConnect={() => confirmInsecure(warning)}
          onCancel={cancelInsecure}
        />
      )}
    </div>
  );
}
