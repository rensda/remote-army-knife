import { useContext, useEffect, useId, useLayoutEffect, useRef, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { isInputMethodKey } from "../lib/inputMethod";
import { PaneActive } from "../lib/paneActive";
import { useOpenModals } from "../stores/openModals";

interface Props {
  title: string;
  children: ReactNode;
  onClose?: () => void;
  width?: number;
}

const DIALOG = "[role=dialog]";
const CONTROLS = "button, input, select, textarea, a[href]";

const focusedDialog = () => document.activeElement?.closest(DIALOG) ?? null;
/** The dialog with the focus. A button that is disabled or goes away loses it: then the last one on screen. */
const topDialog = () => focusedDialog() ?? [...document.querySelectorAll(DIALOG)].filter((d) => !d.closest("[hidden]")).at(-1);

/** Focus a text field or terminal again; the rest of the key press that closed the dialog does not count there. */
function giveBackFocus(field: HTMLElement) {
  field.focus();
  if (document.activeElement !== field) return; // gone, in a hidden tab or behind the lock screen
  const rest = (e: KeyboardEvent) => {
    if (e.type === "keydown" && !e.repeat) {
      window.removeEventListener("keydown", rest, true);
      window.removeEventListener("keypress", rest, true);
    } else {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  };
  window.addEventListener("keydown", rest, true);
  window.addEventListener("keypress", rest, true);
}

/**
 * Modal dialog that can be used with the keyboard alone: it has the focus from the start, Tab stays
 * in it, and Escape closes it when `onClose` is given.
 */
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
  // Without a field that takes the focus itself, the dialog does; also when a dialog on top of it
  // was closed or its tab is shown again. Otherwise the focus stays behind it: a terminal there
  // keeps Tab and Escape for itself, so no key led into the dialog, and got what was typed.
  const dialog = useRef<HTMLDivElement>(null);
  const openModals = useOpenModals((s) => s.openModals);
  // Not an RDP or VNC desktop: with the focus it offers the clipboard to the server.
  const takenFrom = useRef<HTMLInputElement | HTMLTextAreaElement | null>(null);
  useLayoutEffect(() => {
    const own = dialog.current!;
    const focused = focusedDialog();
    if (!paneActive || focused === own) return;
    // Not from a dialog on top of this one: it comes later in the page.
    if (focused && !(focused.compareDocumentPosition(own) & Node.DOCUMENT_POSITION_FOLLOWING)) return;
    const before = document.activeElement;
    if (before instanceof HTMLInputElement || before instanceof HTMLTextAreaElement) takenFrom.current = before;
    own.focus();
  }, [paneActive, openModals]);
  useLayoutEffect(() => {
    const own = dialog.current!;
    return () => {
      const at = document.activeElement;
      if (takenFrom.current && (!at || at === document.body || own.contains(at))) giveBackFocus(takenFrom.current);
    };
  }, []);
  const focusEdge = (last: boolean) => {
    const controls = [...(dialog.current?.querySelectorAll<HTMLElement>(CONTROLS) ?? [])];
    if (last) controls.reverse();
    for (const control of controls) {
      if (control.tabIndex >= 0) control.focus(); // no effect on a disabled or hidden one
      if (document.activeElement === control) return;
    }
    dialog.current?.focus(); // all of them are disabled while it works
  };
  useEffect(() => {
    if (!onClose || !paneActive) return;
    const onKey = (e: KeyboardEvent) => {
      // One press closes one dialog, the one on top.
      if (e.key !== "Escape" || e.repeat || isInputMethodKey(e)) return;
      if (topDialog() !== dialog.current || dialog.current?.querySelector(DIALOG)) return;
      onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, paneActive]);
  // Enter and Space count only for the element the press began on. The Enter that opened this
  // dialog (quick connect, a menu, the form before it) goes on after the dialog has the focus, as
  // the same press or repeated while the key is held: it must not press the focused button. A key
  // held on a button presses it once.
  const pressedOn = useRef<EventTarget | null>(null);
  const ownPressOnly = (e: ReactKeyboardEvent) => {
    // Any key: an input method reports one of its own ("Process") before the blank it types.
    if (e.type === "keydown" && !e.repeat) pressedOn.current = e.target;
    else if (e.key !== "Enter" && e.key !== " ") return;
    else if (e.target !== pressedOn.current || (e.repeat && e.target instanceof HTMLButtonElement)) e.preventDefault();
  };
  return (
    <div
      className="modal-backdrop"
      // A click beside the dialog leaves the focus in it.
      onMouseDown={(e) => e.target === e.currentTarget && e.preventDefault()}
      onKeyDownCapture={ownPressOnly}
      onKeyPressCapture={ownPressOnly}
      onKeyUpCapture={ownPressOnly}
    >
      <span tabIndex={0} onFocus={() => focusEdge(true)} />
      <div ref={dialog} className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} style={{ width }}>
        <h2 id={titleId}>{title}</h2>
        {children}
      </div>
      <span tabIndex={0} onFocus={() => focusEdge(false)} />
    </div>
  );
}
