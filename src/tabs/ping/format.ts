/** Milliseconds as shown: one decimal below 10 ms, whole numbers above ("0.4", "2", "41"). */
export function formatMs(ms: number, lang: string): string {
  return new Intl.NumberFormat(lang, {
    maximumFractionDigits: ms < 10 ? 1 : 0,
  }).format(ms);
}

const pad = (n: number) => String(n).padStart(2, "0");

/** Local wall-clock time, HH:MM:SS. */
export function formatClock(atMs: number): string {
  const d = new Date(atMs);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Compact duration: "45 s", "3 min", "1 h 5 min". */
export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s} s`;
  const min = Math.floor(s / 60);
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  const rest = min % 60;
  return rest ? `${h} h ${rest} min` : `${h} h`;
}
