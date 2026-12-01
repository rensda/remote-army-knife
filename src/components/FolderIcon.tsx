import type { ReactNode } from "react";

/** Icon keys a folder can carry (stored in the vault), in picker order. */
export const FOLDER_ICONS: readonly string[] = [
  "folder",
  "server",
  "network",
  "database",
  "cloud",
  "building",
  "home",
  "lab",
  "shield",
  "star",
  "customer",
  "printer",
  "camera",
  "phone",
  "wifi",
  "tools",
];

// 16×16 outline glyphs, drawn with currentColor.
const PATHS: Record<string, ReactNode> = {
  folder: <path d="M2 4.5h4l1.5 1.5H14v6.5H2z" />,
  server: (
    <>
      <rect x="2.5" y="2.5" width="11" height="4" rx="1" />
      <rect x="2.5" y="9.5" width="11" height="4" rx="1" />
      <path d="M5 4.5h.01M5 11.5h.01" />
    </>
  ),
  network: (
    <>
      <rect x="6" y="2" width="4" height="3" />
      <rect x="1.5" y="11" width="4" height="3" />
      <rect x="10.5" y="11" width="4" height="3" />
      <path d="M8 5v3M3.5 11V8h9v3" />
    </>
  ),
  database: (
    <>
      <ellipse cx="8" cy="4" rx="5" ry="2" />
      <path d="M3 4v8c0 1.1 2.2 2 5 2s5-.9 5-2V4M3 8c0 1.1 2.2 2 5 2s5-.9 5-2" />
    </>
  ),
  cloud: <path d="M4.5 12.5a3 3 0 0 1-.4-5.97A4 4 0 0 1 11.9 6 3.3 3.3 0 0 1 11.5 12.5z" />,
  building: (
    <>
      <path d="M3.5 14V2.5h6V14M9.5 6.5h3V14M2 14h12" />
      <path d="M5.5 5h2M5.5 8h2M5.5 11h2" />
    </>
  ),
  home: <path d="M2 8 8 2.5 14 8M3.5 7v6.5h9V7M6.5 13.5V9.5h3v4" />,
  lab: <path d="M6 2h4M6.5 2v4.5L3 13a1 1 0 0 0 .9 1.5h8.2A1 1 0 0 0 13 13L9.5 6.5V2M4.5 10h7" />,
  shield: <path d="M8 2 13 4v4c0 3-2 5-5 6-3-1-5-3-5-6V4z" />,
  star: <path d="m8 2 1.8 3.7 4 .6-2.9 2.8.7 4L8 11.2 4.4 13.1l.7-4L2.2 6.3l4-.6z" />,
  customer: (
    <>
      <circle cx="8" cy="5.5" r="2.5" />
      <path d="M3 13.5c0-2.8 2.2-4.5 5-4.5s5 1.7 5 4.5z" />
    </>
  ),
  printer: (
    <>
      <path d="M4.5 6V2.5h7V6M4.5 11.5h-2v-5h11v5h-2" />
      <rect x="4.5" y="9.5" width="7" height="4" />
    </>
  ),
  camera: (
    <>
      <path d="M2 5h3l1-1.5h4L11 5h3v8H2z" />
      <circle cx="8" cy="8.5" r="2.2" />
    </>
  ),
  phone: (
    <>
      <rect x="4.5" y="1.5" width="7" height="13" rx="1.2" />
      <path d="M7 12.5h2" />
    </>
  ),
  wifi: (
    <>
      <path d="M1.5 6a9 9 0 0 1 13 0M3.7 8.5a6 6 0 0 1 8.6 0M5.9 11a3 3 0 0 1 4.2 0" />
      <path d="M8 13.2h.01" />
    </>
  ),
  tools: <path d="M10.5 2.5a3.2 3.2 0 0 0-2.7 4.4L2.5 12.2l1.3 1.3 5.3-5.3a3.2 3.2 0 0 0 4.4-2.7L11.7 7 9.5 6.5 9 4.3z" />,
};

export function FolderIcon({ icon }: { icon: string | null }) {
  const key = icon && Object.hasOwn(PATHS, icon) ? icon : "folder";
  return (
    <svg
      className="folder-icon"
      data-icon={key}
      viewBox="0 0 16 16"
      width="14"
      height="14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.3"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {PATHS[key]}
    </svg>
  );
}
