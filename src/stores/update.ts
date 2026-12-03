import { create } from "zustand";
import { listen } from "@tauri-apps/api/event";
import type { UpdateCheck, UpdateProgress } from "../types";

interface UpdateStore {
  /** A newer, verified release the start check found; shown as a hint in the status bar. */
  available: UpdateCheck | null;
  /** Download progress while an installation runs. */
  progress: UpdateProgress | null;
}

export const useUpdate = create<UpdateStore>(() => ({ available: null, progress: null }));

/** Every check result decides the hint: `available` shows or refreshes it, anything else hides it. */
export function applyCheckResult(c: UpdateCheck | null): void {
  useUpdate.setState({ available: c?.status === "available" ? c : null });
}

/** Listens for the core's `update-available` and `update-progress` events. */
export function listenForUpdateEvents(): Promise<() => void> {
  const subs = [
    listen<UpdateCheck | null>("update-available", (e) => applyCheckResult(e.payload)),
    listen<UpdateProgress | null>("update-progress", (e) => {
      if (e.payload) useUpdate.setState({ progress: e.payload });
    }),
  ];
  return Promise.all(subs).then((stops) => () => stops.forEach((stop) => stop()));
}
