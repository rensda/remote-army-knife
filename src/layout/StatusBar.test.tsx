import { render, screen } from "@testing-library/react";
import StatusBar from "./StatusBar";
import { useTabs, type Tab } from "../stores/tabs";
import { useVault } from "../stores/vault";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, autolockRemaining: vi.fn(async () => null) } };
});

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

test("recording_shows_in_the_status_line", () => {
  show({ protocol: "ssh", info: { target: "admin@web01:22", recording: "web01_2026-11-29_16-40-12.txt" } });
  expect(screen.getByText(/· ● Session Log: web01_2026-11-29_16-40-12.txt$/)).toBeInTheDocument();
});
