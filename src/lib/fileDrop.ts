/**
 * Which file tab (and which remote folder) is under a point of the window. Hidden tabs
 * (`display: none`) and the locked background (`visibility: hidden`) are never hit.
 * A file tab only carries `data-file-drop-dir` while it is connected and listed.
 */
export function fileDropTarget(x: number, y: number): { tabId: string; dir: string } | null {
  const el = document.elementFromPoint(x, y);
  const host = el instanceof Element ? (el.closest("[data-file-drop-tab]") as HTMLElement | null) : null;
  const tabId = host?.dataset.fileDropTab;
  const dir = host?.dataset.fileDropDir;
  return tabId && dir ? { tabId, dir } : null;
}
