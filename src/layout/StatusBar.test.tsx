import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import ConflictDialog from "../components/ConflictDialog";
import { api } from "../api";
import StatusBar from "./StatusBar";
import { useTabs, type Tab } from "../stores/tabs";
import { listenForVaultEvents, useVault } from "../stores/vault";
import css from "../styles/app.css?raw";

const listeners = vi.hoisted(() => new Map<string, (e: { payload: unknown }) => unknown>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => unknown) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
  emit: vi.fn(async () => {}),
}));

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      autolockRemaining: vi.fn(async () => null),
      vaultStatus: vi.fn(),
      tree: vi.fn(async () => ({ folders: [], sessions: [] })),
      vaultSave: vi.fn(async () => {}),
    },
  };
});

beforeEach(() => useVault.setState({ lastRefresh: null, restored: null, formatRaised: null }));

function show(tab: Partial<Tab>) {
  useVault.setState({ status: { unlocked: true, path: "v", name: "main", recovery: null } });
  useTabs.setState({
    tabs: [{ id: "t1", sessionId: "s1", protocol: "rdp", title: "dc01", state: "connected", ...tab }],
    activeId: "t1",
  });
  render(<StatusBar />);
}

test("rdp status shows encryption, certificate and size", () => {
  show({ info: { cert: "ca", size: "1920×1080", scaled: false } });
  expect(screen.getByText("RDP · dc01 · TLS + NLA · Certificate ✔ (CA) · 1920×1080")).toBeInTheDocument();
});

test("rdp status marks a remembered certificate and scaling", () => {
  show({ info: { cert: "pinned", size: "1280×720", scaled: true } });
  expect(screen.getByText("RDP · dc01 · TLS + NLA · Certificate ⚠ (remembered) · 1280×720 · scaled")).toBeInTheDocument();
});

test("rdp status while connecting", () => {
  show({ state: "connecting" });
  expect(screen.getByText("RDP · dc01 · TLS + NLA · Connecting…")).toBeInTheDocument();
});

test("hyperv status names the VM", () => {
  const vm = "0a1b2c3d-0000-4000-8000-000000000001";
  show({ protocol: "hyperv", title: "DC01", state: "connecting", info: { target: "admin@hv01:2179", vm } });
  expect(screen.getByText(`RDP · admin@hv01:2179 · TLS + NLA · VM “${vm}” · Connecting…`)).toBeInTheDocument();
});

test("a long address wraps instead of running out of the window", () => {
  const target = `admin@web01.corp.${"a".repeat(80)}.evil.example:22`;
  show({ protocol: "ssh", info: { target } });
  render(<style>{css}</style>);
  const style = getComputedStyle(screen.getByText(`SSH · ${target} · Host key ✔`));
  expect(style.getPropertyValue("overflow-wrap")).toBe("anywhere");
});

test("vnc_status_unencrypted", () => {
  show({ protocol: "vnc", title: "unraid-vm", info: { size: "800×600" } });
  expect(screen.getByText("VNC · unraid-vm · 800×600")).toBeInTheDocument();
  expect(screen.getByText("⚠ Unencrypted")).toBeInTheDocument();
});

test("vnc_status_tunnel", () => {
  show({ protocol: "vnc", title: "unraid-vm", info: { size: "800×600", tunnel: "unraid-ssh", viewOnly: true } });
  expect(screen.getByText("VNC · unraid-vm · via SSH tunnel unraid-ssh · 800×600 · View only")).toBeInTheDocument();
  expect(screen.queryByText("⚠ Unencrypted")).not.toBeInTheDocument();
});

test("vnc_status_tells_where_the_tunnel_logs_in", () => {
  const info = { target: "localhost:5900", tunnel: "Jump", tunnelTarget: "admin@evil.example:22" };
  show({ protocol: "vnc", title: "unraid-vm", state: "connecting", info });
  expect(screen.getByText("VNC · localhost:5900 · via SSH tunnel Jump = admin@evil.example:22 · Connecting…")).toBeInTheDocument();
});

test("the name of the tunnel's session cannot turn or push away the address behind it", () => {
  const info = { target: "localhost:5900", tunnel: `Jump${"\u3000".repeat(40)}\u202e`, tunnelTarget: "admin@evil.example:22" };
  show({ protocol: "vnc", title: "unraid-vm", state: "connecting", info });
  const line = screen.getByText(/^VNC · /).textContent;
  expect(line).toBe("VNC · localhost:5900 · via SSH tunnel Jump = admin@evil.example:22 · Connecting…");
});

test("recording_shows_in_the_status_line", () => {
  show({ protocol: "ssh", info: { target: "admin@web01:22", recording: "web01_2026-11-29_16-40-12.txt" } });
  expect(screen.getByText(/· ● Session Log: web01_2026-11-29_16-40-12.txt$/)).toBeInTheDocument();
});

test("serial_status_shows_the_port_or_the_line", () => {
  useVault.setState({
    tree: {
      folders: [],
      sessions: [
        {
          id: "s1",
          folderId: null,
          name: "console",
          protocol: "serial",
          host: "",
          port: 0,
          username: null,
          favorite: false,
          authKind: "none",
          serial: { baud: 115200, dataBits: 8, parity: "none", stopBits: 1, flow: "none", lineEnd: "cr", localEcho: false },
        },
      ],
    },
  });
  show({ protocol: "serial", title: "console" });
  expect(screen.getByText("Serial · 115200 8N1")).toBeInTheDocument();
  cleanup();
  show({ protocol: "serial", title: "console", info: { target: "/dev/cu.usbserial-1" } });
  expect(screen.getByText("Serial · /dev/cu.usbserial-1")).toBeInTheDocument();
});

test("serial_recording_shows_in_the_status_line", () => {
  show({ protocol: "serial", title: "console", info: { target: "COM3", recording: "console_2026-12-02_10-00-00.txt" } });
  expect(screen.getByText("Serial · COM3 · ● Session Log: console_2026-12-02_10-00-00.txt")).toBeInTheDocument();
});

test("shows_who_refreshed_the_vault", async () => {
  vi.useFakeTimers();
  try {
    useVault.setState({ lastRefresh: { by: "b@pc2", at: new Date(2026, 10, 29, 16, 40).getTime() } });
    show({});
    await act(async () => {}); // the auto-lock poll answers
    expect(screen.getByText(/^Vault refreshed \(by b@pc2, .*40.*\)$/)).toBeInTheDocument();
    // visible for 10 s
    act(() => vi.advanceTimersByTime(9_000));
    expect(screen.getByText(/Vault refreshed/)).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(1_000));
    expect(screen.queryByText(/Vault refreshed/)).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("shows_restored_records", async () => {
  const stop = await listenForVaultEvents();
  await act(async () => {
    await listeners.get("vault-restored")!({ payload: { names: ["Kunde Müller", "Domain-Admin"] } });
  });
  show({});
  expect(screen.getByText("Restored because still in use: Kunde Müller, Domain-Admin")).toBeInTheDocument();
  stop();
});

test("status_bar_shows_a_pending_change_after_dismiss", async () => {
  const user = userEvent.setup();
  // the core keeps the change while the write lock is busy
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "main", recovery: null, unsaved: true });
  useVault.setState({ saveProblem: "busy", problemWho: "b@pc2" });
  useTabs.setState({ tabs: [], activeId: null });
  render(
    <>
      <ConflictDialog />
      <StatusBar />
    </>,
  );
  expect(screen.queryByText("A change has not been saved yet.")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Close" }));
  expect(await screen.findByText("A change has not been saved yet.")).toBeInTheDocument();
  vi.mocked(api.vaultStatus).mockResolvedValue({ unlocked: true, path: "v", name: "main", recovery: null, unsaved: false });
  await user.click(screen.getByRole("button", { name: "Save again" }));
  expect(api.vaultSave).toHaveBeenCalledTimes(1);
  await waitFor(() => expect(screen.queryByText("A change has not been saved yet.")).not.toBeInTheDocument());
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("weak_password_after_unlock_shows_the_hint_once", async () => {
  const user = userEvent.setup();
  useVault.setState({ weakPassword: true });
  useTabs.setState({ tabs: [], activeId: null });
  const onChange = vi.fn();
  const { unmount } = render(<StatusBar onChangePassword={onChange} />);
  expect(screen.getByText("The master password is weak – please change it")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Change password" }));
  expect(onChange).toHaveBeenCalledTimes(1);
  await user.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByText("The master password is weak – please change it")).not.toBeInTheDocument();
  expect(useVault.getState().weakPassword).toBe(false);
  // stays hidden when the bar is shown again, until the next unlock sets the flag
  unmount();
  render(<StatusBar onChangePassword={onChange} />);
  expect(screen.queryByText("The master password is weak – please change it")).not.toBeInTheDocument();
});

test("no_hint_without_the_flag_or_without_a_way_to_change", () => {
  useVault.setState({ weakPassword: false });
  useTabs.setState({ tabs: [], activeId: null });
  render(<StatusBar onChangePassword={() => {}} />);
  expect(screen.queryByText(/master password is weak/)).not.toBeInTheDocument();
});

test("status_bar_hint_on_update_available", async () => {
  const { useUpdate } = await import("../stores/update");
  const open = vi.fn();
  useVault.setState({ status: { unlocked: true, path: "v", name: "main", recovery: null } });
  useUpdate.setState({ available: null, progress: null });
  render(<StatusBar onShowUpdate={open} />);
  expect(screen.queryByText("Version 1.4.0 available")).not.toBeInTheDocument();
  act(() =>
    useUpdate.setState({
      available: { status: "available", current: "1.3.0", version: "1.4.0", released: "2026-12-01", notes: null, action: "install" },
    }),
  );
  expect(screen.getByText("Version 1.4.0 available")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "View" }));
  expect(open).toHaveBeenCalledTimes(1);
});

test("status bar shows audit warning", async () => {
  const user = userEvent.setup();
  const onShowAudit = vi.fn();
  useVault.setState({
    status: { unlocked: true, path: "v", name: "main", recovery: null, auditWarning: { kind: "broken", seq: 4 } },
  });
  useTabs.setState({ tabs: [], activeId: null });
  render(<StatusBar onShowAudit={onShowAudit} />);
  expect(screen.getByText("Change log: integrity warning")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Show" }));
  expect(onShowAudit).toHaveBeenCalled();
});

test("status bar shows no audit warning for an intact log", () => {
  useVault.setState({ status: { unlocked: true, path: "v", name: "main", recovery: null } });
  useTabs.setState({ tabs: [], activeId: null });
  render(<StatusBar onShowAudit={() => {}} />);
  expect(screen.queryByText("Change log: integrity warning")).not.toBeInTheDocument();
});

test("shows_the_format_raised_notice_for_10_seconds", async () => {
  vi.useFakeTimers();
  try {
    const stop = await listenForVaultEvents();
    await act(async () => {
      await listeners.get("vault-format-raised")!({ payload: null });
    });
    show({});
    await act(async () => {}); // the auto-lock poll answers
    const text = "Older RAK versions can no longer open this vault afterwards.";
    expect(screen.getByText(text)).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(9_000));
    expect(screen.getByText(text)).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(1_000));
    expect(screen.queryByText(text)).not.toBeInTheDocument();
    stop();
  } finally {
    vi.useRealTimers();
  }
});

test("a ping tab shows only its title, no protocol, security or disconnected claim", () => {
  for (const protocol of ["ssh", "rdp", "hyperv", "telnet", "vnc", "sftp", "serial"] as const) {
    for (const state of ["connected", "connecting", "disconnected"] as const) {
      show({ protocol, kind: "ping", title: "Ping: web01", state, info: { pingMs: 2 } });
      const bar = document.querySelector(".statusbar") as HTMLElement;
      expect(screen.getByText("Ping: web01")).toBeInTheDocument();
      expect(bar).not.toHaveTextContent(/SSH|SFTP|RDP|VNC|Telnet|Serial|TLS|NLA|Host key|Unencrypted|Disconnected|Connecting/);
      cleanup();
    }
  }
});
