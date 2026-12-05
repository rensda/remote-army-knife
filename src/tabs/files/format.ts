import type { EntryKind } from "../../types";

/** `drwxr-xr-x` style; empty when the server sent no mode. */
export function formatMode(mode: number | null, kind: EntryKind): string {
  if (mode === null) return "";
  const type = (mode & 0o170000) >>> 0;
  const t =
    type === 0o040000 ? "d" : type === 0o120000 ? "l" : type === 0o100000 ? "-" : kind === "dir" ? "d" : kind === "symlink" ? "l" : "-";
  const specials: [number, string, string][] = [
    [0o4000, "s", "S"],
    [0o2000, "s", "S"],
    [0o1000, "t", "T"],
  ];
  let out = t;
  for (let i = 0; i < 3; i++) {
    const bits = (mode >> (6 - i * 3)) & 7;
    const [flag, lower, upper] = specials[i];
    const special = (mode & flag) !== 0;
    out += bits & 4 ? "r" : "-";
    out += bits & 2 ? "w" : "-";
    out += special ? (bits & 1 ? lower : upper) : bits & 1 ? "x" : "-";
  }
  return out;
}

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

/** Binary units, one decimal from KiB up, number format of the UI language. */
export function formatSize(bytes: number, lang: string): string {
  let v = bytes;
  let u = 0;
  while (v >= 1024 && u < UNITS.length - 1) {
    v /= 1024;
    u++;
  }
  const n = new Intl.NumberFormat(lang, { maximumFractionDigits: u === 0 ? 0 : 1 }).format(v);
  return `${n} ${UNITS[u]}`;
}

/** Date and time in the UI language; empty without a time or for one no date can hold. */
export function formatDate(unix: number | null, lang: string): string {
  if (unix === null) return "";
  const date = new Date(unix * 1000);
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat(lang, { dateStyle: "short", timeStyle: "short" }).format(date);
}
