import { useOpenModals } from "../stores/openModals";
import { useTabs } from "../stores/tabs";

/** The active tab that could not take the focus because a dialog was open. */
let waiting: { tabId: string; focus: () => void } | null = null;

/**
 * Focus a tab's terminal or desktop when the moment is not the user's: the login finished, a
 * command came back. The server can choose that moment, and what is typed next goes to it. So
 * while a dialog is open the tab waits: the rest of a password typed there must not go to the
 * server. A click or key in the tab itself needs no such check and calls `focus()` directly.
 *
 * `wait: false`: no focus after the dialog either, the tab stays without it until a click. For
 * RDP and VNC, whose focus also offers the clipboard to the server: text just copied in the
 * dialog must not go out on its own.
 */
export function focusTab(tabId: string, focus: () => void, { wait = true } = {}): void {
  if (useOpenModals.getState().openModals === 0) focus();
  // A tab in the background would not have got the focus either.
  else if (wait && useTabs.getState().activeId === tabId) waiting = { tabId, focus };
}

/** The last dialog is closed: the waiting tab gets the focus, unless the user moved on. */
function focusWaiting() {
  // Another dialog took its place (a login prompt that waited, the next question).
  if (!waiting || useOpenModals.getState().openModals > 0) return;
  const { tabId, focus } = waiting;
  waiting = null;
  const nowhere = !document.activeElement || document.activeElement === document.body;
  if (nowhere && useTabs.getState().activeId === tabId) focus();
}

useOpenModals.subscribe((s) => {
  // Later: the closing dialog is still in the page now, and its successor is not yet counted.
  if (waiting && s.openModals === 0) setTimeout(focusWaiting);
});
