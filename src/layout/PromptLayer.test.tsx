import { render, screen } from "@testing-library/react";
import PromptLayer from "./PromptLayer";
import { useSshPrompts } from "../stores/sshPrompts";
import type { Tab } from "../stores/tabs";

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

test("vnc tab (the tunnel's key): named, but never trusted from here", () => {
  render(<PromptLayer tab={tab("vnc")} locked={false} />);
  expect(screen.getByText("Changed in the vault by kollege@pc2.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Trust" })).not.toBeInTheDocument();
});
