import { useCallback, useEffect, useRef } from "react";
import type { PointerEvent as ReactPointerEvent } from "react";

/**
 * Drag & drop inside the window with pointer events. HTML5 drag & drop is off in the
 * WebView on Windows while the native file-drop handler is active (needed so files
 * from Explorer reach the core), so tree and tab bar use this instead.
 *
 * Drop targets are elements with a `data-drop` attribute.
 */
export interface PointerDragOptions<S> {
  onDrop: (source: S, target: HTMLElement) => void;
  /** The drop target under the pointer while dragging (`null` = none / ended). */
  onOver?: (target: HTMLElement | null) => void;
  /** Movement in px before a press becomes a drag (default 4). */
  threshold?: number;
}

function dropTargetAt(x: number, y: number): HTMLElement | null {
  const el = document.elementFromPoint(x, y);
  return el instanceof Element ? (el.closest("[data-drop]") as HTMLElement | null) : null;
}

export function usePointerDrag<S>(opts: PointerDragOptions<S>): (source: S) => {
  onPointerDown: (e: ReactPointerEvent) => void;
} {
  const latest = useRef(opts);
  latest.current = opts;
  const cleanup = useRef<(() => void) | null>(null);

  useEffect(() => () => cleanup.current?.(), []);

  return useCallback((source: S) => {
    const onPointerDown = (e: ReactPointerEvent) => {
      if (e.button !== 0) return;
      cleanup.current?.();
      const startX = e.clientX;
      const startY = e.clientY;
      const threshold = latest.current.threshold ?? 4;
      let dragging = false;
      let over: HTMLElement | null = null;

      const setOver = (t: HTMLElement | null) => {
        if (t !== over) {
          over = t;
          latest.current.onOver?.(t);
        }
      };
      const end = () => {
        window.removeEventListener("pointermove", move);
        window.removeEventListener("pointerup", up);
        window.removeEventListener("pointercancel", end);
        window.removeEventListener("blur", end);
        window.removeEventListener("keydown", key, true);
        document.body.classList.remove("dragging");
        if (dragging) latest.current.onOver?.(null);
        over = null;
        dragging = false;
        cleanup.current = null;
      };
      const move = (ev: PointerEvent) => {
        // Released outside the window: no pointerup arrived, but no button is held now.
        if (ev.buttons === 0) {
          end();
          return;
        }
        if (!dragging) {
          if (Math.hypot(ev.clientX - startX, ev.clientY - startY) <= threshold) return;
          dragging = true;
          document.body.classList.add("dragging");
        }
        setOver(dropTargetAt(ev.clientX, ev.clientY));
      };
      const up = (ev: PointerEvent) => {
        const target = dragging ? dropTargetAt(ev.clientX, ev.clientY) : null;
        end();
        if (target) latest.current.onDrop(source, target);
      };
      const key = (ev: KeyboardEvent) => {
        if (ev.key === "Escape" && dragging) {
          ev.stopPropagation();
          end();
        }
      };
      window.addEventListener("pointermove", move);
      window.addEventListener("pointerup", up);
      window.addEventListener("pointercancel", end);
      window.addEventListener("blur", end);
      window.addEventListener("keydown", key, true);
      cleanup.current = end;
    };
    return { onPointerDown };
  }, []);
}
