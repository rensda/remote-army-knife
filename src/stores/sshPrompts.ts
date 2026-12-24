import { create } from "zustand";
import type { ConnAddress } from "../types";

// A new host key or RDP certificate is never asked here: the core asks in a native dialog of
// its own, so a script in the page cannot trust one.

export interface HostKeyChangedEvent {
  type: "hostKeyChanged";
  host: string;
  port: number;
  oldFingerprint: string;
  newFingerprint: string;
  /** The vault trusts the new key, put there by this colleague (`?`: the entry was deleted). */
  changedBy?: string | null;
  /** VNC over SSH: the tunnel's session, whose key this is (set by the VNC tab). */
  tunnelSessionId?: string | null;
}

export interface CredentialsEvent {
  type: "credentials";
  promptId: number;
  kind: "password" | "passphrase" | "interactive";
  name?: string | null;
  instructions?: string | null;
  prompts: { text: string; echo: boolean }[];
  /** Initial values of the fields, same order as `prompts`. */
  defaults?: string[];
  attempt: number;
  canSave: boolean;
  /** Where the answer goes, if the core said so: a VNC tab's tunnel logs in elsewhere than the tab. */
  address?: ConnAddress;
}

/** A transfer target exists (from a file tab's transfer channel). */
export interface TransferConflictEvent {
  type: "transferConflict";
  promptId: number;
  /** Transfer id. */
  id: number;
  name: string;
  isDir: boolean;
}

export type PromptEvent = HostKeyChangedEvent | CredentialsEvent | TransferConflictEvent;

interface SshPromptsStore {
  byTab: Record<string, PromptEvent[]>;
  push: (tabId: string, e: PromptEvent) => void;
  /** Remove an answered question. */
  resolve: (promptId: number) => void;
  dismissChanged: (tabId: string) => void;
  clearTab: (tabId: string) => void;
  forTab: (tabId: string) => PromptEvent[];
}

const NONE: PromptEvent[] = [];

/** Open questions from the core, per terminal tab, oldest first. */
export const useSshPrompts = create<SshPromptsStore>((set, get) => ({
  byTab: {},
  push: (tabId, e) => set((s) => ({ byTab: { ...s.byTab, [tabId]: [...(s.byTab[tabId] ?? []), e] } })),
  resolve: (promptId) =>
    set((s) => ({
      byTab: Object.fromEntries(
        Object.entries(s.byTab).map(([t, list]) => [t, list.filter((p) => !("promptId" in p) || p.promptId !== promptId)]),
      ),
    })),
  dismissChanged: (tabId) =>
    set((s) => ({ byTab: { ...s.byTab, [tabId]: (s.byTab[tabId] ?? []).filter((p) => p.type !== "hostKeyChanged") } })),
  clearTab: (tabId) =>
    set((s) => {
      const { [tabId]: _, ...rest } = s.byTab;
      return { byTab: rest };
    }),
  forTab: (tabId) => get().byTab[tabId] ?? NONE,
}));
