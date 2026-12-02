import { create } from "zustand";

export interface HostKeyQuestionEvent {
  type: "hostKeyQuestion";
  promptId: number;
  host: string;
  port: number;
  algorithm: string;
  fingerprint: string;
  otherAlgorithmsKnown: boolean;
}

export interface HostKeyChangedEvent {
  type: "hostKeyChanged";
  host: string;
  port: number;
  oldFingerprint: string;
  newFingerprint: string;
  /** The vault trusts the new key, put there by this colleague (`?`: the entry was deleted). */
  changedBy?: string | null;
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

/** An RDP server certificate the system does not vouch for (spec 7). */
export interface RdpCertQuestionEvent {
  type: "rdpCertQuestion";
  promptId: number;
  host: string;
  port: number;
  fingerprint: string;
  /** Set when the certificate changed since it was remembered. */
  oldFingerprint: string | null;
  /** Issued for a different host name (possibly by a trusted authority). */
  nameMismatch: boolean;
  /** The vault trusts this certificate, put there by this colleague (`?`: entry deleted). */
  changedBy?: string | null;
}

export type PromptEvent =
  | HostKeyQuestionEvent
  | HostKeyChangedEvent
  | CredentialsEvent
  | TransferConflictEvent
  | RdpCertQuestionEvent;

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
