import type { ReactNode } from "react";

/** Icon keys a folder may use (same list as the core's `FOLDER_ICONS`). Absent = `folder`. */
export const FOLDER_ICON_KEYS = [
  "folder",
  "company",
  "site",
  "datacenter",
  "cloud",
  "network",
  "customer",
  "lab",
  "security",
  "home",
] as const;
export type FolderIconKey = (typeof FOLDER_ICON_KEYS)[number];

/** Colour keys (same list as the core's `FOLDER_COLORS`); the colours are `--folder-<key>`. */
export const FOLDER_COLOR_KEYS = ["red", "orange", "yellow", "green", "teal", "blue", "purple", "gray"] as const;
export type FolderColorKey = (typeof FOLDER_COLOR_KEYS)[number];

/** Inner shapes of the 16x16 icons (stroke only, drawn in `currentColor`). */
const SHAPES: Record<FolderIconKey, ReactNode> = {
  folder: <path d="M1.5 4.5v8h13v-7H7.5l-1.5-2h-4.5z" />,
  company: (
    <>
      <path d="M3 14V2.5h7V14M10 6.5h3V14M1.5 14h13" />
      <path d="M5 5h3M5 8h3M5 11h3" />
    </>
  ),
  site: (
    <>
      <path d="M8 14.5s4.5-4.2 4.5-8a4.5 4.5 0 0 0-9 0c0 3.8 4.5 8 4.5 8z" />
      <circle cx="8" cy="6.5" r="1.6" />
    </>
  ),
  datacenter: (
    <>
      <rect x="2" y="2" width="12" height="4" rx="1" />
      <rect x="2" y="10" width="12" height="4" rx="1" />
      <path d="M4.5 4h.01M4.5 12h.01M8 6v4" />
    </>
  ),
  cloud: <path d="M4.5 12.5a3 3 0 0 1-.3-5.98 4 4 0 0 1 7.6 1.1 2.45 2.45 0 0 1-.3 4.88z" />,
  network: (
    <>
      <circle cx="8" cy="3.5" r="1.7" />
      <circle cx="3.5" cy="12.5" r="1.7" />
      <circle cx="12.5" cy="12.5" r="1.7" />
      <path d="M7 5l-2.6 6M9 5l2.6 6M5.2 12.5h5.6" />
    </>
  ),
  customer: (
    <>
      <circle cx="8" cy="5" r="2.5" />
      <path d="M3 14c0-3 2.2-4.8 5-4.8s5 1.8 5 4.8z" />
    </>
  ),
  lab: <path d="M6 2h4M7 2v4.5L2.8 13a1 1 0 0 0 .9 1.5h8.6a1 1 0 0 0 .9-1.5L9 6.5V2M4.6 10h6.8" />,
  security: (
    <>
      <path d="M8 1.8l5 1.8v4c0 3.2-2.2 5.4-5 6.6-2.8-1.2-5-3.4-5-6.6v-4z" />
      <path d="M5.8 8l1.6 1.6L10.4 6.5" />
    </>
  ),
  home: <path d="M1.8 8L8 2.3 14.2 8M3.5 7v7h3.5v-4h2v4h3.5V7" />,
};

const isIconKey = (k: string | null | undefined): k is FolderIconKey =>
  !!k && (FOLDER_ICON_KEYS as readonly string[]).includes(k);
const isColorKey = (k: string | null | undefined): k is FolderColorKey =>
  !!k && (FOLDER_COLOR_KEYS as readonly string[]).includes(k);

/**
 * A folder's symbol. An absent or unknown icon key (a newer version's) shows the plain folder;
 * an unknown colour shows none. The colour is the icon's, never the label's.
 */
export function FolderIcon({
  icon,
  color,
  size = 16,
}: {
  icon?: string | null;
  color?: string | null;
  size?: number;
}) {
  const key = isIconKey(icon) ? icon : "folder";
  const cls = `folder-icon${isColorKey(color) ? ` folder-color-${color}` : ""}`;
  return (
    <span className={cls} data-icon={key} aria-hidden="true">
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
        focusable="false"
      >
        {SHAPES[key]}
      </svg>
    </span>
  );
}
