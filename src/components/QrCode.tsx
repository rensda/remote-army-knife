import { useMemo } from "react";
import { encodeQr } from "../lib/qr";

/** A QR code as inline SVG: always dark on white with a quiet zone, so phones can read it in both themes. */
export default function QrCode({ text, label, size = 132 }: { text: string; label: string; size?: number }) {
  const { path, n } = useMemo(() => {
    const m = encodeQr(text);
    let d = "";
    m.forEach((row, y) => row.forEach((dark, x) => dark && (d += `M${x + 4} ${y + 4}h1v1h-1z`)));
    return { path: d, n: m.length + 8 };
  }, [text]);
  return (
    <svg role="img" aria-label={label} width={size} height={size} viewBox={`0 0 ${n} ${n}`} shapeRendering="crispEdges">
      <rect width={n} height={n} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}
