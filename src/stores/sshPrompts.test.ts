import { useSshPrompts, type PromptEvent } from "./sshPrompts";

const hk = (promptId: number): PromptEvent => ({
  type: "credentials",
  promptId,
  kind: "password",
  prompts: [{ text: "", echo: false }],
  attempt: 1,
  canSave: true,
});

beforeEach(() => useSshPrompts.setState({ byTab: {} }));

const ids = (tab: string) =>
  useSshPrompts
    .getState()
    .forTab(tab)
    .map((p) => ("promptId" in p ? p.promptId : -1));

test("prompt queue per tab", () => {
  const s = useSshPrompts.getState();
  s.push("t1", hk(1));
  s.push("t1", hk(2));
  s.push("t2", hk(3));
  expect(ids("t1")).toEqual([1, 2]);
  useSshPrompts.getState().resolve(1);
  expect(ids("t1")).toEqual([2]);
  useSshPrompts.getState().clearTab("t1");
  expect(useSshPrompts.getState().forTab("t1")).toEqual([]);
  expect(ids("t2")).toEqual([3]);
});

test("hostKeyChanged events are kept until dismissed", () => {
  const s = useSshPrompts.getState();
  s.push("t1", { type: "hostKeyChanged", host: "h", port: 22, oldFingerprint: "a", newFingerprint: "b" });
  expect(useSshPrompts.getState().forTab("t1")).toHaveLength(1);
  useSshPrompts.getState().dismissChanged("t1");
  expect(useSshPrompts.getState().forTab("t1")).toHaveLength(0);
});
