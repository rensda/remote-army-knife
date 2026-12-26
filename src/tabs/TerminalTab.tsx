import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Channel } from "@tauri-apps/api/core";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import "@xterm/xterm/css/xterm.css";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useSshPrompts } from "../stores/sshPrompts";
import { useTabs, type Tab } from "../stores/tabs";
import { keepsChange, useVault } from "../stores/vault";
import { DEFAULT_OPTIONS, sameAddress, type ConnAddress, type SessionDetail, type SessionOptions, type SshEvent } from "../types";
import { focusTab } from "./focusTab";
import { useTargetConfirm } from "./useTargetConfirm";
import InsecureWarningDialog from "../dialogs/InsecureWarningDialog";
import SerialPortDialog from "../dialogs/SerialPortDialog";
import { terminalBackend } from "./terminal/backend";
import { LEFT_OUT, LineRecorder, logSize, MAX_WAITING } from "./terminal/lineRecorder";
import { zoomKey, zoomStep } from "./terminal/zoom";
import { terminalShortcut } from "./terminal/keys";
import { addressText, dialogText, hostText, REASON_MAX } from "../lib/dialogText";
import { isInputMethodKey } from "../lib/inputMethod";
import { isMac, primaryMod } from "../lib/platform";
import { keepZeroWidths, limitWork, onTerminalData, writeOutput } from "./terminal/limits";
import { activateLink, plainLinksAddon } from "./terminal/links";
import { serialErrorAction } from "./terminal/serialPort";
import { hasControlKey, needsPasteConfirm, pastePreview, sanitizePaste } from "./terminal/paste";
import { xtermTheme } from "./terminal/themes";
import { useTabCommand } from "../stores/tabCommands";

const RESIZE_DELAY_MS = 100;

/** SSH, Telnet or serial terminal of one tab. Stays mounted while the tab exists (also when hidden/locked). */
export default function TerminalTab({ tab }: { tab: Tab }) {
  const { t } = useTranslation();
  const isTelnet = tab.protocol === "telnet";
  const isSerial = tab.protocol === "serial";
  const backend = useMemo(() => terminalBackend(isSerial ? "serial" : isTelnet ? "telnet" : "ssh"), [isTelnet, isSerial]);
  const host = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const fit = useRef<FitAddon | null>(null);
  const search = useRef<SearchAddon | null>(null);
  const [options, setOptions] = useState<SessionOptions | null>(tab.sessionId ? null : DEFAULT_OPTIONS);
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  /** Telnet: the "unencrypted" question is open, for this address. */
  const [warning, setWarning] = useState<ConnAddress | null>(null);
  /** Telnet: where the user confirmed it in this tab. */
  const acknowledged = useRef<ConnAddress | null>(null);
  /** Where the connection really goes, as the core told it. */
  const address = useRef<ConnAddress | null>(null);
  /** Serial: this PC has no port for the session yet; the picker is open. */
  const [portDialog, setPortDialog] = useState(false);
  /** Serial: the user just picked a port; the next result decides whether "not found" asks again. */
  const pickedJustNow = useRef(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [pasteText, setPasteText] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const unlocked = useVault((s) => s.status.unlocked);
  const copyOnSelect = useVault((s) => s.settings?.copyOnSelect ?? true);
  const update = useTabs((s) => s.update);

  /** Font size of this session for this user: a saved zoom (personal) wins over the
   *  session's own. Ctrl+0 goes back to it. A ref: changing it must not recreate the terminal. */
  const baseFontSize = useRef(DEFAULT_OPTIONS.fontSize);

  // Session options (font, theme) — no secrets involved.
  useEffect(() => {
    if (!tab.sessionId) return;
    api
      .sessionGet(tab.sessionId)
      .then((d) => {
        setDetail(d);
        // The core does not apply the personal value itself.
        baseFontSize.current = d.personal.fontSize ?? d.options.fontSize;
        setOptions(d.options);
      })
      .catch(() => setOptions(DEFAULT_OPTIONS));
  }, [tab.sessionId]);

  /** The user ended the session from the tab menu: the "closed" event says so. */
  const endedByUser = useRef(false);

  // ----- recording (design 5.3): lines from the screen, file written by the core -----
  const recorder = useRef<LineRecorder | null>(null);
  /**
   * Start, writes and stop go to the core one after another. It has one recording per tab: what is
   * left of the last one must not get into the next one, or end it.
   */
  const logChain = useRef<Promise<void>>(Promise.resolve());
  /** Set while recorded lines are on their way into the open file. */
  const writing = useRef<Promise<void> | null>(null);
  /** Output of the current connection. The end of an older one must not stop a new recording. */
  const output = useRef<Channel<ArrayBuffer> | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** The last paste got nothing, because the window was not active. Apart from `notice`: a paste must not hide that one. */
  const [pasteInactive, setPasteInactive] = useState(false);
  const optionsRef = useRef<SessionOptions | null>(options);
  optionsRef.current = options;
  const detailRef = useRef<SessionDetail | null>(detail);
  detailRef.current = detail;

  const queueLog = useCallback((job: () => Promise<unknown>) => {
    logChain.current = logChain.current.then(job).then(
      () => {},
      () => {},
    );
  }, []);

  const stopRecording = useCallback(
    (reason: "disconnected" | "closed" | "stopped") => {
      const r = recorder.current;
      if (!r) return;
      recorder.current = null;
      r.stop();
      queueLog(() => api.terminalLogStop(tab.id, reason));
      update(tab.id, { info: { recording: null } });
    },
    [tab.id, queueLog, update],
  );

  const startRecording = useCallback(
    (chooseFolder: boolean) => {
      const tm = term.current;
      if (!tm || recorder.current) return;
      // Takes the lines from now on, and they wait until the core has opened the file: the first
      // ones are not lost, and a session that ends before that ends its recording as well.
      let file: "opening" | "open" | "none" = "opening";
      let waiting = 0;
      const r: LineRecorder = new LineRecorder(tm, (lines) => {
        if (file === "opening") {
          // As long as the user takes to choose a folder, and a server can send a lot meanwhile.
          if (waiting > MAX_WAITING) return;
          waiting += logSize(lines);
          if (waiting > MAX_WAITING) lines = [LEFT_OUT];
        }
        queueLog(async () => {
          if (file === "none") return;
          await api.terminalLogWrite(tab.id, lines).catch(() => {
            if (recorder.current === r) stopRecording("stopped");
            setNotice(t("errors.log.write_failed"));
          });
        });
        if (file !== "open") return;
        const written = logChain.current;
        writing.current = written;
        void written.then(() => {
          if (writing.current === written) writing.current = null;
        });
      });
      recorder.current = r;
      // Now: the tab may be connected elsewhere when it is this job's turn.
      const at = address.current;
      queueLog(async () => {
        const d = detailRef.current;
        try {
          const path = await api.terminalLogStart(
            tab.id,
            {
              sessionId: tab.sessionId,
              sessionName: d?.name ?? null,
              protocol: isSerial ? "serial" : isTelnet ? "telnet" : "ssh",
              host: at?.host ?? d?.host ?? tab.target?.host ?? "",
              port: at?.port ?? d?.port ?? tab.target?.port ?? 0,
              user: at?.username ?? d?.username ?? tab.target?.user ?? null,
            },
            chooseFolder,
          );
          file = "open";
          setNotice(null);
          if (recorder.current === r) update(tab.id, { info: { recording: path.split(/[\\/]/).pop() ?? path } });
        } catch (e) {
          file = "none";
          if (recorder.current === r) stopRecording("stopped");
          const code = e instanceof ApiError ? e.code : "unknown";
          // the user closed the folder dialog: nothing to report
          if (code !== "log.cancelled") setNotice(t(errorKey(code)));
        }
      });
    },
    [tab.id, tab.sessionId, tab.target, isTelnet, isSerial, queueLog, stopRecording, update, t],
  );
  const stopRecordingRef = useRef(stopRecording);
  stopRecordingRef.current = stopRecording;
  const startRecordingRef = useRef(startRecording);
  startRecordingRef.current = startRecording;

  // ----- zoom (design 5.4): Ctrl+wheel / Ctrl +/-/0, for this tab only -----
  const fontSize = useRef<number | null>(null);
  const [zoomHint, setZoomHint] = useState<string | null>(null);
  const zoomTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(zoomTimer.current), []);
  const applyFont = useCallback(
    (size: number) => {
      const tm = term.current;
      if (!tm || size === fontSize.current) return;
      fontSize.current = size;
      tm.options.fontSize = size;
      // New cell size: refit; the resize goes to the server like a window resize.
      fit.current?.fit();
      update(tab.id, { info: { fontSize: size } });
      setZoomHint(`${size} pt`);
      window.clearTimeout(zoomTimer.current);
      zoomTimer.current = window.setTimeout(() => setZoomHint(null), 1200);
    },
    [tab.id, update],
  );
  /** delta 0: back to this user's font size of the session. */
  const zoom = useCallback(
    (delta: -1 | 0 | 1) => {
      const base = baseFontSize.current;
      applyFont(delta === 0 ? base : zoomStep(fontSize.current ?? base, delta));
    },
    [applyFont],
  );
  const zoomRef = useRef(zoom);
  zoomRef.current = zoom;

  /** M5: a stored secret never goes to an unconfirmed target without asking. */
  const startRef = useRef<() => void>(() => {});
  const confirm = useTargetConfirm(tab.sessionId, () => startRef.current());

  const connect = useCallback(() => {
    const tm = term.current;
    if (!tm) return;
    endedByUser.current = false;
    setFailure(null);
    setBannerError(null);
    // Still running if the end of the old connection is on its way.
    stopRecordingRef.current("disconnected");
    const data = new Channel<ArrayBuffer>();
    output.current = data;
    // Flow control: acknowledge output once xterm has processed it; the core pauses
    // reading from the server while too much is unacknowledged.
    data.onmessage = (buf) => {
      const bytes = new Uint8Array(buf);
      // Empty: the end of the output. "closed" comes on another channel, which can overtake this one,
      // and xterm has the last lines on the screen only once it has worked through all before.
      if (bytes.length === 0) {
        tm.write("", () => {
          if (output.current === data) stopRecordingRef.current("disconnected");
        });
        return;
      }
      // In order with the output, but before it: the first message after an overload is recorded.
      if (recorder.current) tm.write("", () => recorder.current?.received(bytes.length));
      writeOutput(tm, bytes, () => {
        const ack = () => void backend.ack(tab.id, bytes.length).catch(() => {});
        // Else a server that is faster than the disk of the recording fills the memory. A serial
        // line cannot be made to wait: what RAK does not read there is lost.
        if (writing.current && !isSerial) void writing.current.then(ack);
        else ack();
      });
    };
    const events = new Channel<SshEvent>();
    const prompts = useSshPrompts.getState();
    events.onmessage = (e) => {
      switch (e.type) {
        case "connecting":
          address.current = e.address;
          update(tab.id, {
            state: "connecting",
            info: { message: undefined, target: isSerial ? hostText(e.address.host) : addressText(e.address) },
          });
          break;
        case "credentials":
          prompts.push(tab.id, e);
          break;
        case "hostKeyChanged":
          prompts.push(tab.id, e);
          update(tab.id, { state: "disconnected" });
          setFailure("ssh.host_key_changed");
          break;
        case "connected":
          pickedJustNow.current = false;
          update(tab.id, { state: "connected", info: { legacy: e.legacy } });
          focusTab(tab.id, () => term.current?.focus());
          if (optionsRef.current?.logEnabled) startRecordingRef.current(false);
          break;
        case "closed": {
          useSshPrompts.getState().clearTab(tab.id);
          const message = endedByUser.current
            ? t("tabmenu.ended")
            : e.reason === "network"
              ? t("terminal.network_lost", { message: dialogText(e.message ?? "", REASON_MAX) })
              : e.exitStatus != null
                ? t("terminal.closed_exit", { code: e.exitStatus })
                : t("terminal.closed_by_server");
          update(tab.id, { state: "disconnected", info: { message } });
          break;
        }
        case "error":
          stopRecordingRef.current("disconnected");
          useSshPrompts.getState().clearTab(tab.id);
          update(tab.id, { state: "disconnected" });
          {
            const picked = pickedJustNow.current;
            pickedJustNow.current = false;
            if (serialErrorAction(e.code, picked) === "ask") setPortDialog(true);
            else setFailure(e.code);
          }
          break;
      }
    };
    backend
      .connect({
        tabId: tab.id,
        sessionId: tab.sessionId,
        quick: tab.target ? { host: tab.target.host, port: tab.target.port, user: tab.target.user ?? null } : null,
        cols: tm.cols,
        rows: tm.rows,
        data,
        events,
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
        const picked = pickedJustNow.current;
        pickedJustNow.current = false;
        // Serial: no port for this PC yet, or the saved one is not found. Not a failure, the picker asks.
        if (err instanceof ApiError && serialErrorAction(err.code, picked) === "ask") {
          setPortDialog(true);
          return;
        }
        setFailure(err instanceof ApiError ? err.code : "unknown");
        confirm.handle(err);
      });
    // `confirm` is a new object on every render; the two members it uses are stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id, tab.sessionId, tab.target, isSerial, update, t, backend, confirm.handle, confirm.withoutStored]);

  /**
   * Connect, but for Telnet first ask (spec 7): once per stored session and address, always for
   * quick connect. The session is read again: a colleague may have changed it since the tab opened.
   */
  const start = useCallback(async () => {
    if (!isTelnet) return connect();
    let to: ConnAddress = tab.target ?? { host: tab.title, port: 23 };
    if (tab.sessionId) {
      try {
        const d = await api.sessionGet(tab.sessionId);
        setDetail(d);
        to = { host: d.host, port: d.port };
        if (d.personal.insecureAck || sameAddress(acknowledged.current, to)) return connect();
      } catch (e) {
        update(tab.id, { state: "disconnected" });
        setFailure(e instanceof ApiError ? e.code : "unknown");
        return;
      }
    }
    setWarning(to);
  }, [isTelnet, tab.id, tab.sessionId, tab.target, tab.title, connect, update]);
  startRef.current = () => void start();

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

  const userName = detail?.username ?? tab.target?.user ?? null;
  const sendUser = () => {
    if (!userName) return;
    // From the vault: a colleague could have put commands behind the name, each line break an Enter.
    const refused = hasControlKey(userName);
    setBannerError(refused ? "credentials.user_control" : null);
    if (!refused) backend.input(tab.id, `${userName}\r`).catch(() => {});
    term.current?.focus();
  };
  const sendPassword = (): void => {
    setBannerError(null);
    api
      .telnetSendPassword(tab.id)
      .catch((e) => {
        // The target is unconfirmed: ask; after "Senden und merken" send again.
        if (!confirm.handle(e, sendPassword)) setBannerError(e instanceof ApiError ? e.code : "unknown");
      })
      .finally(() => focusTab(tab.id, () => term.current?.focus()));
  };

  /** Serial menu commands. The core types the password itself; it never passes through the UI. */
  const serialCommand = (run: () => Promise<void>) => {
    setNotice(null);
    run()
      .catch((e) => setNotice(t(errorKey(e instanceof ApiError ? e.code : "unknown"))))
      .finally(() => focusTab(tab.id, () => term.current?.focus()));
  };

  /** Every paste ends here: control characters removed, several lines asked first. */
  const pasteSafely = useCallback((raw: string) => {
    const text = sanitizePaste(raw);
    if (!text) return;
    if (needsPasteConfirm(text)) setPasteText(text);
    else term.current?.paste(text);
  }, []);

  const doPaste = useCallback(async () => {
    // From the core: WKWebView's readText() needs a click on a "Paste" bubble every time.
    const text = await api.clipboardReadText().catch(() => "");
    // The core gives nothing to a window without the focus, and on macOS a right click leaves it
    // with the other program.
    setPasteInactive(!text && !document.hasFocus());
    pasteSafely(text);
  }, [pasteSafely]);

  // Create the terminal once options are known; connect right away.
  useEffect(() => {
    if (!options || !host.current || term.current) return;
    const tm = new Terminal({
      fontFamily: '"Cascadia Mono", Consolas, "SF Mono", monospace',
      fontSize: baseFontSize.current,
      theme: xtermTheme(options.theme),
      scrollback: 10_000,
      cursorBlink: true,
      allowProposedApi: false,
      // OSC 8 hyperlinks from the server: their target is their own, whatever text they show,
      // so the core always asks first (natively). Plain-text links below open at once unless
      // part of their text is hidden or they may not be what the user sees.
      linkHandler: {
        activate: (event, uri) => activateLink(event, uri, (u) => api.linkOpen("terminal_osc8", u).catch(() => {})),
        allowNonHttpProtocols: false,
      },
    });
    limitWork(tm);
    const fa = new FitAddon();
    const sa = new SearchAddon();
    tm.loadAddon(fa);
    tm.loadAddon(sa);
    // Links only with Ctrl+click (⌘-click on macOS) and only http(s) — never file: or custom schemes.
    // A plain link that may not be what the user sees goes as "terminal_osc8": asks first.
    tm.loadAddon(plainLinksAddon(tm, (kind, u) => api.linkOpen(kind, u).catch(() => {})));
    tm.open(host.current);
    keepZeroWidths(tm);
    // The web view's own paste (Shift+Insert, middle click on Linux, Edit menu) fires a paste
    // event that xterm would send raw. Catch it first (capture phase) and take the safe path.
    const hostEl = host.current;
    const onNativePaste = (e: ClipboardEvent) => {
      e.preventDefault();
      e.stopImmediatePropagation();
      pasteSafely(e.clipboardData?.getData("text/plain") ?? "");
    };
    hostEl.addEventListener("paste", onNativePaste, true);
    fa.fit();
    term.current = tm;
    fit.current = fa;
    search.current = sa;

    onTerminalData(tm, (d) => {
      backend.input(tab.id, d).catch(() => {});
    });
    tm.onResize(({ cols, rows }) => {
      backend.resize(tab.id, cols, rows).catch(() => {});
    });
    fontSize.current = baseFontSize.current;
    // Ctrl+wheel (⌘+wheel on macOS) zooms the terminal, not the whole window (WebView default).
    tm.attachCustomWheelEventHandler((e) => {
      if (!primaryMod(e)) return true;
      e.preventDefault();
      if (e.deltaY !== 0) zoomRef.current(e.deltaY < 0 ? 1 : -1);
      return false;
    });
    tm.attachCustomKeyEventHandler((e) => {
      if (e.type !== "keydown") return true;
      const z = zoomKey(e);
      if (z !== null) {
        zoomRef.current(z);
        return false;
      }
      const s = terminalShortcut(e);
      // On macOS no ⌘ combo ever reaches the server. Other ⌘ combos keep their default so the
      // native menu still gets ⌘Q/⌘H/⌘M.
      if (isMac() && e.metaKey && s === null) return false;
      // xterm does not prevent the default, so the web view would also run its own Copy/Paste
      // (WKWebView: Edit menu; WebView2: Ctrl+Shift+V = PasteAndMatchStyle; WebKitGTK:
      // PasteAsPlainText) and paste a second time.
      if (s !== null) e.preventDefault();
      if (s === "copy") {
        if (tm.hasSelection()) navigator.clipboard.writeText(tm.getSelection()).catch(() => {});
        return false;
      }
      if (s === "paste") {
        doPaste();
        return false;
      }
      if (s === "search") {
        setSearchOpen(true);
        return false;
      }
      return true;
    });

    let timer: number | undefined;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        // Hidden tabs have no size; fitting them would shrink the remote PTY to nothing.
        if (host.current && host.current.offsetWidth > 0 && host.current.offsetHeight > 0) fa.fit();
      }, RESIZE_DELAY_MS);
    });
    ro.observe(host.current);

    void start();

    return () => {
      hostEl.removeEventListener("paste", onNativePaste, true);
      ro.disconnect();
      window.clearTimeout(timer);
      stopRecordingRef.current("closed");
      backend.close(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
      tm.dispose();
      term.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [options]);

  // Copy on select (setting). Terminal text is not a vault secret.
  useEffect(() => {
    const tm = term.current;
    if (!tm || !copyOnSelect) return;
    const d = tm.onSelectionChange(() => {
      if (tm.hasSelection()) navigator.clipboard.writeText(tm.getSelection()).catch(() => {});
    });
    return () => d.dispose();
  }, [copyOnSelect, options]);

  const preview = pasteText ? pastePreview(pasteText) : null;

  useTabCommand(tab.id, (cmd) => {
    if (cmd === "saveFontSize" && tab.sessionId && fontSize.current) {
      const size = fontSize.current;
      const id = tab.sessionId;
      // Personal in a team vault (the core decides). A change waiting in the core (team-upgrade
      // question, busy, …) is up to the save-problem dialog; the size counts already.
      useVault
        .getState()
        .mutate(() => api.sessionSetFontSize(id, size))
        .then(() => {
          baseFontSize.current = size;
        })
        .catch((e) => {
          if (keepsChange(e)) baseFontSize.current = size;
          else setNotice(t(errorKey(e instanceof ApiError ? e.code : "unknown")));
        });
    } else if (cmd === "sendBreak" && isSerial) {
      serialCommand(() => api.serialSendBreak(tab.id));
    } else if (cmd === "sendPassword" && isSerial) {
      serialCommand(() => api.serialSendPassword(tab.id));
    } else if (cmd === "recordStart" && tab.state === "connected") {
      startRecording(true);
    } else if (cmd === "recordStop") {
      stopRecording("stopped");
    } else if (cmd === "disconnect") {
      // A recording stops at the end of the output, see connect().
      endedByUser.current = true;
      backend.close(tab.id).catch(() => {});
      useSshPrompts.getState().clearTab(tab.id);
      setFailure(null);
      update(tab.id, { state: "disconnected", info: { message: t("tabmenu.ended") } });
    } else if (cmd === "reconnect" && tab.state === "disconnected" && unlocked) {
      void start();
    }
  });

  return (
    <div className="terminal-tab">
      {isTelnet && (
        <div className="insecure-banner" role="note">
          <span>⚠ {t("telnet.banner")}</span>
          {bannerError && <span className="error-text">{t(errorKey(bannerError))}</span>}
          {tab.state === "connected" && userName && <button onClick={sendUser}>{t("telnet.send_user")}</button>}
          {tab.state === "connected" && detail?.hasPassword && <button onClick={sendPassword}>{t("telnet.send_password")}</button>}
        </div>
      )}
      {searchOpen && (
        <div className="terminal-search">
          <input
            autoFocus
            value={query}
            placeholder={t("terminal.search_placeholder")}
            onChange={(e) => {
              setQuery(e.target.value);
              search.current?.findNext(e.target.value, { incremental: true });
            }}
            onKeyDown={(e) => {
              if (isInputMethodKey(e.nativeEvent)) return;
              if (e.key === "Enter") {
                if (e.shiftKey) search.current?.findPrevious(query);
                else search.current?.findNext(query);
              }
              if (e.key === "Escape") {
                setSearchOpen(false);
                search.current?.clearDecorations();
                term.current?.focus();
              }
            }}
          />
          <button onClick={() => search.current?.findPrevious(query)}>{t("terminal.search_previous")}</button>
          <button onClick={() => search.current?.findNext(query)}>{t("terminal.search_next")}</button>
          <button onClick={() => setSearchOpen(false)} aria-label={t("common.close")}>
            ✕
          </button>
        </div>
      )}
      <div
        ref={host}
        className="terminal-host"
        onContextMenu={(e) => {
          e.preventDefault();
          doPaste();
        }}
      />
      {zoomHint && <div className="terminal-zoom">{zoomHint}</div>}
      {(notice || pasteInactive) && (
        <div className="terminal-notice" role="status">
          <span>{[notice, pasteInactive && t("terminal.paste_inactive")].filter(Boolean).join(" ")}</span>
          <button
            onClick={() => {
              setNotice(null);
              setPasteInactive(false);
            }}
            aria-label={t("common.close")}
          >
            ✕
          </button>
        </div>
      )}
      {tab.state === "disconnected" && (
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
      {portDialog && tab.sessionId && (
        <SerialPortDialog
          sessionId={tab.sessionId}
          onChosen={(port) => {
            setPortDialog(false);
            pickedJustNow.current = true;
            update(tab.id, { info: { target: port } });
            connect();
          }}
          onCancel={() => {
            setPortDialog(false);
            setFailure("serial.port_needed");
          }}
        />
      )}
      {warning && (
        <InsecureWarningDialog target={addressText(warning)} onConnect={() => confirmInsecure(warning)} onCancel={cancelInsecure} />
      )}
      {preview && pasteText && (
        <Modal title={t("terminal.paste_title")} onClose={() => setPasteText(null)}>
          <p>{t("terminal.paste_text", { count: preview.lines.length + preview.more })}</p>
          <pre className="paste-preview">{preview.lines.join("\n")}</pre>
          {preview.more > 0 && <p className="muted">{t("terminal.paste_more", { count: preview.more })}</p>}
          <div className="actions">
            <button onClick={() => setPasteText(null)} autoFocus>
              {t("common.cancel")}
            </button>
            <button
              className="primary"
              onClick={() => {
                term.current?.paste(pasteText);
                setPasteText(null);
                focusTab(tab.id, () => term.current?.focus());
              }}
            >
              {t("terminal.paste")}
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
