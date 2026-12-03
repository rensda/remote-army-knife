/** `YYYY-MM-DD HH:MM UTC`, the same text the core's native questions show (Rust `utc_text`). */
export function utcText(ms: number): string {
  const d = new Date(Math.max(0, ms));
  const p = (n: number, width = 2) => String(n).padStart(width, "0");
  return `${p(d.getUTCFullYear(), 4)}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`;
}
