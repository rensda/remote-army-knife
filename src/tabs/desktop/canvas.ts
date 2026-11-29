/** One changed rectangle from the core: `[x][y][w][h]` (u16 LE) + `w*h` RGBA pixels. */
export interface RectPacket {
  x: number;
  y: number;
  w: number;
  h: number;
  pixels: Uint8ClampedArray;
}

export function parsePacket(buf: ArrayBuffer): RectPacket | null {
  if (buf.byteLength < 8) return null;
  const v = new DataView(buf);
  const [x, y, w, h] = [0, 2, 4, 6].map((o) => v.getUint16(o, true));
  if (w === 0 || h === 0 || buf.byteLength !== 8 + w * h * 4) return null;
  return { x, y, w, h, pixels: new Uint8ClampedArray(buf, 8) };
}

/**
 * Client coordinates → remote desktop pixels for a canvas shown with `object-fit: contain`
 * (aspect ratio kept, letterboxed), clamped to the desktop.
 */
export function toRemote(
  clientX: number,
  clientY: number,
  rect: Pick<DOMRect, "left" | "top" | "width" | "height">,
  remoteW: number,
  remoteH: number,
): { x: number; y: number } {
  const scale = Math.min(rect.width / remoteW, rect.height / remoteH) || 1;
  const offX = (rect.width - remoteW * scale) / 2;
  const offY = (rect.height - remoteH * scale) / 2;
  const clamp = (n: number, max: number) => Math.min(max - 1, Math.max(0, Math.floor(n)));
  return {
    x: clamp((clientX - rect.left - offX) / scale, remoteW),
    y: clamp((clientY - rect.top - offY) / scale, remoteH),
  };
}

/** Collects packets and draws them together once per animation frame. */
export class FramePainter {
  private pending: ArrayBuffer[] = [];

  constructor(private makeImage: (w: number, h: number) => ImageData = (w, h) => new ImageData(w, h)) {}

  push(buf: ArrayBuffer): void {
    this.pending.push(buf);
  }

  get hasPending(): boolean {
    return this.pending.length > 0;
  }

  /**
   * Draw everything collected; returns the bytes to acknowledge to the core. A resize
   * marker (`w = h = 0`, size in `x`/`y`) calls `onResize` in order with the pixels.
   */
  flush(ctx: CanvasRenderingContext2D, onResize?: (width: number, height: number) => void): number {
    let bytes = 0;
    for (const buf of this.pending) {
      bytes += buf.byteLength;
      const marker = resizeMarker(buf);
      if (marker) {
        onResize?.(marker.width, marker.height);
        continue;
      }
      const p = parsePacket(buf);
      if (!p) continue;
      const img = this.makeImage(p.w, p.h);
      img.data.set(p.pixels);
      ctx.putImageData(img, p.x, p.y);
    }
    this.pending = [];
    return bytes;
  }
}

/** The core's "desktop has a new size" packet: 8 bytes, `w = h = 0`, size in `x`/`y`. */
export function resizeMarker(buf: ArrayBuffer): { width: number; height: number } | null {
  if (buf.byteLength !== 8) return null;
  const v = new DataView(buf);
  if (v.getUint16(4, true) !== 0 || v.getUint16(6, true) !== 0) return null;
  return { width: v.getUint16(0, true), height: v.getUint16(2, true) };
}
