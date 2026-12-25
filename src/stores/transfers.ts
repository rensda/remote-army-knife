import { create } from "zustand";
import type { TransferEvent } from "../types";

export interface TransferRow {
  id: number;
  direction: "up" | "down";
  label: string;
  doneBytes: number;
  totalBytes: number;
  file: string;
  state: "queued" | "running" | "done" | "failed" | "cancelled";
  code?: string;
  files?: number;
  skipped?: number;
  linksOut?: number;
  linkNames?: string[];
}

interface TransfersStore {
  byTab: Record<string, TransferRow[]>;
  apply: (tabId: string, e: TransferEvent) => void;
  /** Remove done, failed and cancelled rows. */
  clearFinished: (tabId: string) => void;
  clearTab: (tabId: string) => void;
}

export const isFinished = (r: TransferRow) => r.state === "done" || r.state === "failed" || r.state === "cancelled";

/** Transfer progress per file tab (fed by the core's transfer channel). */
export const useTransfers = create<TransfersStore>((set) => ({
  byTab: {},
  apply: (tabId, e) =>
    set((s) => {
      const rows = s.byTab[tabId] ?? [];
      const patch = (id: number, p: Partial<TransferRow>) => rows.map((r) => (r.id === id ? { ...r, ...p } : r));
      let next: TransferRow[];
      switch (e.type) {
        case "queued":
          next = [
            ...rows.filter((r) => r.id !== e.id),
            { id: e.id, direction: e.direction, label: e.label, doneBytes: 0, totalBytes: 0, file: "", state: "queued" },
          ];
          break;
        case "progress":
          next = patch(e.id, { state: "running", doneBytes: e.doneBytes, totalBytes: e.totalBytes, file: e.file });
          break;
        case "finished":
          next = patch(e.id, {
            state: "done",
            files: e.files,
            skipped: e.skipped,
            linksOut: e.linksOut,
            linkNames: e.linkNames,
          });
          break;
        case "failed":
          next = patch(e.id, { state: "failed", code: e.code, file: e.file ?? "" });
          break;
        case "cancelled":
          next = patch(e.id, { state: "cancelled" });
          break;
        default:
          return s;
      }
      return { byTab: { ...s.byTab, [tabId]: next } };
    }),
  clearFinished: (tabId) => set((s) => ({ byTab: { ...s.byTab, [tabId]: (s.byTab[tabId] ?? []).filter((r) => !isFinished(r)) } })),
  clearTab: (tabId) =>
    set((s) => {
      const { [tabId]: _, ...rest } = s.byTab;
      return { byTab: rest };
    }),
}));
