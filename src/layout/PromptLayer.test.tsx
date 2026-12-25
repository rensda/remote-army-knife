import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import Modal from "../components/Modal";
import PromptLayer from "./PromptLayer";
import { api } from "../api";
import { useSshPrompts, type CredentialsEvent, type HostKeyChangedEvent } from "../stores/sshPrompts";
import { tabCommands } from "../stores/tabCommands";
import type { Tab } from "../stores/tabs";
import css from "../styles/app.css?raw";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, sessionTrustKey: vi.fn() } };
});

const tab = (protocol: Tab["protocol"]): Tab => ({ id: "t1", sessionId: "s1", protocol, title: "x", state: "disconnected" });

beforeEach(() => {
  useSshPrompts.setState({
    byTab: {
      t1: [
        {
          type: "hostKeyChanged",
          host: "web01",
          port: 22,
          oldFingerprint: "SHA256:old",
          newFingerprint: "SHA256:new",
          changedBy: "kollege@pc2",
        },
      ],
    },
  });
});

test.each(["ssh", "sftp"] as const)("%s tab: the colleague's key can be trusted", (p) => {
  render(<PromptLayer tab={tab(p)} locked={false} />);
  expect(screen.getByText("Changed in the vault by kollege@pc2.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Trust" })).toBeInTheDocument();
});

test("vnc tab: the tunnel's key can be trusted, for the session the tunnel uses", async () => {
  vi.mocked(api.sessionTrustKey).mockResolvedValue(true);
  const [event] = useSshPrompts.getState().forTab("t1") as HostKeyChangedEvent[];
  useSshPrompts.setState({ byTab: { t1: [{ ...event, tunnelSessionId: "ssh-1" }] } });
  const reconnect = vi.spyOn(tabCommands, "send");
  render(<PromptLayer tab={tab("vnc")} locked={false} />);
  await userEvent.click(screen.getByRole("button", { name: "Trust" }));
  expect(api.sessionTrustKey).toHaveBeenCalledWith("ssh-1", "SHA256:new");
  await waitFor(() => expect(reconnect).toHaveBeenCalledWith("t1", "reconnect"));
  expect(useSshPrompts.getState().forTab("t1")).toEqual([]);
});

test("vnc tab without a tunnel session: named, but never trusted from here", () => {
  render(<PromptLayer tab={tab("vnc")} locked={false} />);
  expect(screen.getByText("Changed in the vault by kollege@pc2.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Trust" })).not.toBeInTheDocument();
});

const login = (promptId: number, text: string): CredentialsEvent => ({
  type: "credentials",
  promptId,
  kind: "interactive",
  prompts: [{ text, echo: false }],
  attempt: 1,
  canSave: false,
});

test("a login names where it goes: the tab's address, or the one of the tunnel that asks", () => {
  const password: CredentialsEvent = { ...login(7, ""), kind: "password" };
  useSshPrompts.setState({
    byTab: { t1: [password, { ...password, promptId: 8, address: { host: "jump", port: 22, username: "ops" } }] },
  });
  const vnc: Tab = {
    ...tab("vnc"),
    title: "admin@web01:5900",
    info: { target: "localhost:5900", tunnel: "Jump", tunnelTarget: "ops@jump:22" },
  };
  render(<PromptLayer tab={vnc} locked={false} />);
  const dialog = () => screen.getByRole("dialog", { name: "Password – admin@web01:5900" });
  expect(dialog()).toHaveTextContent("Connection to localhost:5900 (via tunnel “ops@jump:22”)");
  act(() => useSshPrompts.getState().resolve(7));
  expect(dialog()).toHaveTextContent("Connection to ops@jump:22");
  expect(dialog()).not.toHaveTextContent("localhost");
});

test("a login for a Hyper-V session names the VM", () => {
  useSshPrompts.setState({ byTab: { t1: [{ ...login(7, ""), kind: "password" }] } });
  const vm = "0a1b2c3d-0000-4000-8000-000000000001";
  render(<PromptLayer tab={{ ...tab("hyperv"), info: { target: "admin@hv01:2179", vm } }} locked={false} />);
  expect(screen.getByRole("dialog")).toHaveTextContent(`Connection to admin@hv01:2179 (VM “${vm}”)`);
});

test("the address of a login is shown whole and without hidden characters", () => {
  const host = `web01.corp.${"a".repeat(80)}.evil\u202e.example`;
  useSshPrompts.setState({ byTab: { t1: [{ ...login(7, "Code:"), address: { host, port: 22, username: "admin" } }] } });
  render(<PromptLayer tab={tab("ssh")} locked={false} />);
  const line = screen.getByText(`Connection to admin@web01.corp.${"a".repeat(80)}.evil.example:22`);
  expect(line).toBeInTheDocument();
  // jsdom has no layout: the rule that wraps it instead of cutting its end off at the dialog's edge.
  render(<style>{css}</style>);
  expect(getComputedStyle(line).getPropertyValue("overflow-wrap")).toBe("anywhere");
});

/** Another dialog with a password field, as MainWindow renders it: next to the prompt. */
function Page({ dialog, id = "t1" }: { dialog: boolean; id?: string }) {
  return (
    <>
      <PromptLayer tab={{ ...tab("ssh"), id }} locked={false} />
      {dialog && (
        <Modal title="Other">
          <input aria-label="secret" autoFocus />
        </Modal>
      )}
    </>
  );
}

test("a question that arrives while another dialog is open waits and leaves the keyboard there", async () => {
  useSshPrompts.setState({ byTab: {} });
  const { rerender } = render(<Page dialog />);
  await userEvent.keyboard("ma");
  act(() => useSshPrompts.getState().push("t1", login(7, "Password:")));
  expect(screen.queryByLabelText("Password:")).not.toBeInTheDocument();
  await userEvent.keyboard("ster");
  expect(screen.getByLabelText("secret")).toHaveValue("master");
  rerender(<Page dialog={false} />);
  expect(screen.getByLabelText("Password:")).toHaveFocus();
});

test("a question already on screen stays, with its input, when another dialog opens", async () => {
  useSshPrompts.setState({ byTab: { t1: [login(7, "Password:")] } });
  const { rerender } = render(<Page dialog={false} />);
  await userEvent.type(screen.getByLabelText("Password:"), "abc");
  rerender(<Page dialog />);
  expect(screen.getByLabelText("Password:")).toHaveValue("abc");
});

test("the next question follows the answered one, also after a tab switch", async () => {
  useSshPrompts.setState({ byTab: { t1: [login(7, "First:"), login(8, "Second:")], t2: [login(9, "Third:")] } });
  const { rerender } = render(<Page dialog={false} />);
  expect(screen.getByLabelText("First:")).toBeInTheDocument();
  act(() => useSshPrompts.getState().resolve(7));
  expect(screen.getByLabelText("Second:")).toHaveFocus();
  rerender(<Page dialog={false} id="t2" />);
  expect(screen.getByLabelText("Third:")).toHaveFocus();
});
