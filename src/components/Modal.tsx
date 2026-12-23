import { useContext, useEffect, useId, useLayoutEffect, type ReactNode } from "react";
import { PaneActive } from "../lib/paneActive";
import { useOpenModals } from "../stores/openModals";

interface Props {
  title: string;
  children: ReactNode;
  onClose?: () => void;
  width?: number;
}

/** Simple modal dialog. Escape closes it when `onClose` is given. */
export default function Modal({ title, children, onClose, width = 440 }: Props) {
  const titleId = useId();
  // Counted as open while it is on screen: not in a hidden tab (the native menu, the login prompts
  // and `focusTab` read this). A layout effect: counted as soon as its first field has the focus.
  const paneActive = useContext(PaneActive);
  useLayoutEffect(() => {
    if (!paneActive) return;
    useOpenModals.getState().increment();
    return () => useOpenModals.getState().decrement();
  }, [paneActive]);
  useEffect(() => {
    if (!onClose) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop">
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} style={{ width }}>
        <h2 id={titleId}>{title}</h2>
        {children}
      </div>
    </div>
  );
}
