import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import i18n from "../i18n";
import PingTab from "./PingTab";
import { api } from "../api";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";
import type { PingEvent, SessionSummary } from "../types";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      pingStart: vi.fn(),
      pingPause: vi.fn(async () => {}),
      pingStop: vi.fn(async () => {}),
    },
  };
});

const session: SessionSummary = {
  id: "s1",
  folderId: null,
  name: "web01",
  protocol: "ssh",
  host: "web01.lan",
  port: 22,
  username: null,
  favorite: false,
  authKind: "none",
};

function Harness() {
  const current = useTabs((s) => s.tabs[0]);
  return current ? <PingTab tab={current} /> : null;
}

let emit: (e: PingEvent) => void = () => {};
const at = new Date(2026, 11, 14, 14, 2, 10).getTime();

function attempt(over: Partial<Extract<PingEvent, { kind: "attempt" }>> = {}): PingEvent {
  return {
    kind: "attempt",
    atMs: at,
    method: "icmp",
    port: null,
    outcome: "reply",
    ms: 2,
    mode: "icmp",
    ...over,
  };
}

const tab = () => useTabs.getState().tabs[0];
const status = () => document.querySelector(".ping-status") as HTMLElement;
const tiles = () => document.querySelector(".ping-tiles") as HTMLElement;

async function open() {
  vi.mocked(api.pingStart).mockImplementation(async (_tab, _session, onEvent) => {
    emit = (e) => act(() => onEvent(e));
    return { host: "web01.lan", port: 22 };
  });
  useVault.setState({ tree: { folders: [], sessions: [session] } });
  useTabs.setState({
    tabs: [
      {
        id: "t1",
        sessionId: "s1",
        protocol: "ssh",
        title: "Ping: web01",
        state: "placeholder",
        kind: "ping",
      } as Tab,
    ],
    activeId: "t1",
  });
  const view = render(<Harness />);
  await waitFor(() => expect(api.pingStart).toHaveBeenCalled());
  return view;
}

beforeAll(async () => {
  await i18n.changeLanguage("de");
});
afterAll(async () => {
  await i18n.changeLanguage("en");
});
beforeEach(() => {
  vi.clearAllMocks();
});

test("mount starts the ping, unmount stops it", async () => {
  const view = await open();
  expect(api.pingStart).toHaveBeenCalledWith("t1", "s1", expect.any(Function));
  view.unmount();
  await waitFor(() => expect(api.pingStop).toHaveBeenCalledWith("t1"));
});

test("before the first result the tab is grey and says it is starting", async () => {
  await open();
  expect(within(status()).getByText("Startet …")).toBeInTheDocument();
  expect(tab().state).toBe("connecting");
});

test("a reply shows reachable, its time and the method", async () => {
  await open();
  emit({ kind: "resolved", ip: "10.0.0.12" });
  emit(attempt({ ms: 2 }));
  expect(within(status()).getByText("Erreichbar")).toBeInTheDocument();
  expect(status()).toHaveTextContent("2 ms");
  expect(within(status()).getByText("per ICMP")).toBeInTheDocument();
  expect(status()).toHaveTextContent("web01 · 10.0.0.12");
  expect(status()).toHaveTextContent(/seit 14:02:10 erreichbar \(/);
  expect(tab().state).toBe("connected");
  expect(tab().info?.pingMs).toBe(2);
});

test("a TCP attempt names the port in the status and the table", async () => {
  await open();
  emit({ kind: "resolved", ip: "10.0.0.12" });
  emit(attempt({ method: "tcp", port: 22, mode: "tcp", ms: 5 }));
  expect(within(status()).getByText("über TCP 22 (ICMP antwortet nicht)")).toBeInTheDocument();
  const table = document.querySelector(".ping-table") as HTMLElement;
  expect(within(table).getByText("TCP 22")).toBeInTheDocument();
  expect(within(table).getByText("Antwort")).toBeInTheDocument();
});

test("ICMP denied by the system says so and shows how to allow it", async () => {
  await open();
  emit({ kind: "resolved", ip: "10.0.0.12" });
  emit({ kind: "icmpDenied" });
  emit(attempt({ method: "tcp", port: 22, mode: "tcp", ms: 5 }));
  expect(within(status()).getByText("über TCP 22 (ICMP auf diesem Computer nicht erlaubt)")).toBeInTheDocument();
  expect(status()).toHaveTextContent("net.ipv4.ping_group_range");
  expect(within(status()).queryByText("über TCP 22 (ICMP antwortet nicht)")).not.toBeInTheDocument();
});

test("a lost ping shows unreachable and a red tab", async () => {
  await open();
  emit(attempt({ ms: 3 }));
  emit(attempt({ outcome: "lost", ms: null, atMs: at + 1000 }));
  expect(within(status()).getByText("Nicht erreichbar")).toBeInTheDocument();
  expect(within(document.querySelector(".ping-table") as HTMLElement).getByText("Keine Antwort")).toBeInTheDocument();
  expect(tab().state).toBe("disconnected");
  expect(tab().info?.pingMs).toBeNull();
});

test("pause tells the core, offers resume and greys the tab", async () => {
  await open();
  emit(attempt());
  expect(tab().state).toBe("connected");
  await userEvent.click(screen.getByRole("button", { name: "Pause" }));
  expect(api.pingPause).toHaveBeenCalledWith("t1", true);
  expect(screen.getByRole("button", { name: "Weiter" })).toBeInTheDocument();
  expect(tab().state).toBe("connecting");
  await userEvent.click(screen.getByRole("button", { name: "Weiter" }));
  expect(api.pingPause).toHaveBeenLastCalledWith("t1", false);
  expect(tab().state).toBe("connected");
});

test("reset clears the tiles", async () => {
  await open();
  emit(attempt({ ms: 2 }));
  emit(attempt({ outcome: "lost", ms: null }));
  expect(within(tiles()).getByText("2")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Zurücksetzen" }));
  const sent = within(tiles()).getByText("Gesendet").parentElement as HTMLElement;
  const lost = within(tiles()).getByText("Verloren").parentElement as HTMLElement;
  expect(sent).toHaveTextContent(/^Gesendet0$/);
  expect(lost).toHaveTextContent(/^Verloren0$/);
  expect(document.querySelectorAll(".ping-bar")).toHaveLength(0);
});

test("an unresolvable name says so", async () => {
  await open();
  emit({ kind: "unresolved", atMs: at });
  expect(within(status()).getByText("Name nicht auflösbar")).toBeInTheDocument();
});

test("while paused the status says paused and shows no since line", async () => {
  await open();
  emit(attempt());
  expect(status()).toHaveTextContent(/seit/);
  await userEvent.click(screen.getByRole("button", { name: "Pause" }));
  expect(within(status()).getByText("Pausiert")).toBeInTheDocument();
  expect(within(status()).queryByText("Erreichbar")).not.toBeInTheDocument();
  expect(status()).not.toHaveTextContent(/seit/);
});

test("reset while paused still says paused, not starting", async () => {
  await open();
  emit(attempt());
  await userEvent.click(screen.getByRole("button", { name: "Pause" }));
  await userEvent.click(screen.getByRole("button", { name: "Zurücksetzen" }));
  expect(within(status()).getByText("Pausiert")).toBeInTheDocument();
  expect(within(status()).queryByText("Startet …")).not.toBeInTheDocument();
  expect(tab().state).toBe("connecting");
});
