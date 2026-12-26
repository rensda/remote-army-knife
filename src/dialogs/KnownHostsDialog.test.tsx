import { render, screen } from "@testing-library/react";
import { vi } from "vitest";
import KnownHostsDialog from "./KnownHostsDialog";
import type { KnownHost } from "../types";

const host: KnownHost = {
  id: "1",
  host: "web01.example",
  port: 22,
  kind: "ssh",
  algorithm: "ssh-ed25519",
  fingerprint: "SHA256:abc",
  addedMs: 0,
};
const hosts: KnownHost[] = [host, { ...host, id: "2", fingerprint: "renewed by IT, please keep" }];

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, knownHostsList: vi.fn(async () => hosts) } };
});

test("text in place of a fingerprint is not listed as one", async () => {
  render(<KnownHostsDialog onClose={() => {}} />);
  expect(await screen.findByText("SHA256:abc")).toBeInTheDocument();
  expect(screen.getByText("Invalid: the entry holds no fingerprint")).toBeInTheDocument();
  expect(screen.queryByText(/renewed by IT/)).not.toBeInTheDocument();
});
