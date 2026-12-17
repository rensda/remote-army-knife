import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../api";
import TargetConfirmDialog from "../dialogs/TargetConfirmDialog";
import { useVault } from "../stores/vault";
import type { TargetChange } from "../types";

/**
 * M5 for one tab. `handle(err)` takes the error of a connect (or of Telnet "Passwort senden")
 * and returns true when it was `session.target_unconfirmed`: `dialog` then asks.
 *
 * - "Senden und merken": the connect is repeated (`reconnect`) or, for "Passwort senden", the
 *   send (`retry`); the flag is dropped, the target is confirmed now.
 * - "Ohne gespeicherte Zugangsdaten verbinden": `withoutStored` turns on and STAYS on for every
 *   later connect of this tab (reconnect button, tab menu), until the user confirms the target.
 * - "Abbrechen": nothing happens, the tab stays disconnected.
 */
export function useTargetConfirm(sessionId: string | null, reconnect: () => void) {
  const [pending, setPending] = useState<{ change: TargetChange; retry?: () => void } | null>(null);
  const withoutStored = useRef(false);
  // Locking closes everything that shows vault data; nothing stays pending behind the lock.
  const unlocked = useVault((s) => s.status.unlocked);
  useEffect(() => {
    if (!unlocked) setPending(null);
  }, [unlocked]);
  const reconnectRef = useRef(reconnect);
  reconnectRef.current = reconnect;

  const handle = useCallback(
    (err: unknown, retry?: () => void): boolean => {
      if (!(err instanceof ApiError) || !err.targetChange || !sessionId) return false;
      setPending({ change: err.targetChange, retry });
      return true;
    },
    [sessionId],
  );

  let dialog: ReactNode = null;
  if (pending && sessionId && unlocked) {
    const { retry } = pending;
    dialog = (
      <TargetConfirmDialog
        key={pending.change.token}
        sessionId={sessionId}
        change={pending.change}
        onConfirmed={() => {
          withoutStored.current = false;
          setPending(null);
          (retry ?? reconnectRef.current)();
        }}
        onWithout={() => {
          withoutStored.current = true;
          setPending(null);
          if (!retry) reconnectRef.current();
        }}
        onCancel={() => setPending(null)}
      />
    );
  }
  return { handle, dialog, withoutStored };
}
