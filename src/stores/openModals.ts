import { create } from "zustand";

interface OpenModalsStore {
  /** Modal dialogs on screen right now (the shared Modal registers itself). */
  openModals: number;
  increment: () => void;
  decrement: () => void;
}

/** How many modal dialogs are open; the native Mac menu is disabled while it is above 0. */
export const useOpenModals = create<OpenModalsStore>((set) => ({
  openModals: 0,
  increment: () => set((s) => ({ openModals: s.openModals + 1 })),
  decrement: () => set((s) => ({ openModals: Math.max(0, s.openModals - 1) })),
}));
