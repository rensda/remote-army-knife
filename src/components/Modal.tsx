import { useContext, useEffect, useId, useLayoutEffect, useRef, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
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
  // Enter and Space count only for the element the press began on. The Enter that opened this
  // dialog (quick connect, a menu, the form before it) goes on after the dialog has the focus, as
  // the same press or repeated while the key is held: it must not press the focused button. A key
  // held on a button presses it once.
  const pressedOn = useRef<EventTarget | null>(null);
  const ownPressOnly = (e: ReactKeyboardEvent) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    if (e.type === "keydown" && !e.repeat) pressedOn.current = e.target;
    else if (e.target !== pressedOn.current || (e.repeat && e.target instanceof HTMLButtonElement)) e.preventDefault();
  };
  return (
    <div className="modal-backdrop" onKeyDownCapture={ownPressOnly} onKeyPressCapture={ownPressOnly} onKeyUpCapture={ownPressOnly}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} style={{ width }}>
        <h2 id={titleId}>{title}</h2>
        {children}
      </div>
    </div>
  );
}
