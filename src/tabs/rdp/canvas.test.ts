import { FramePainter, parsePacket, toRemote } from "./canvas";

function packet(x: number, y: number, w: number, h: number): ArrayBuffer {
  const buf = new ArrayBuffer(8 + w * h * 4);
  const v = new DataView(buf);
  [x, y, w, h].forEach((n, i) => v.setUint16(i * 2, n, true));
  new Uint8Array(buf, 8).fill(7);
  return buf;
}

describe("parsePacket", () => {
  it("parsePacket_reads_le_header", () => {
    const p = parsePacket(packet(300, 2, 2, 3));
    expect(p).toMatchObject({ x: 300, y: 2, w: 2, h: 3 });
    expect(p?.pixels.length).toBe(2 * 3 * 4);
    expect(p?.pixels[0]).toBe(7);
  });

  it("rejects_short_or_inconsistent_packets", () => {
    expect(parsePacket(new ArrayBuffer(4))).toBeNull();
    const bad = packet(0, 0, 2, 2).slice(0, 12);
    expect(parsePacket(bad)).toBeNull();
    expect(parsePacket(packet(0, 0, 0, 5))).toBeNull();
  });
});

describe("toRemote", () => {
  // 1000×500 element showing a 1920×1080 desktop: scale = min(1000/1920, 500/1080) → height-bound.
  const rect = { left: 10, top: 20, width: 1000, height: 500 } as DOMRect;

  it("toRemote_letterboxed_maps_corners", () => {
    const scale = 500 / 1080;
    const offX = (1000 - 1920 * scale) / 2;
    expect(toRemote(10 + offX, 20, rect, 1920, 1080)).toEqual({ x: 0, y: 0 });
    const br = toRemote(10 + offX + 1920 * scale - 0.01, 20 + 499.99, rect, 1920, 1080);
    expect(br).toEqual({ x: 1919, y: 1079 });
  });

  it("toRemote_clamps_outside_points", () => {
    expect(toRemote(0, 0, rect, 1920, 1080)).toEqual({ x: 0, y: 0 });
    expect(toRemote(5000, 5000, rect, 1920, 1080)).toEqual({ x: 1919, y: 1079 });
  });
});

describe("FramePainter", () => {
  it("painter_returns_bytes_for_ack", () => {
    const put = vi.fn();
    const ctx = { putImageData: put } as unknown as CanvasRenderingContext2D;
    const painter = new FramePainter((w, h) => ({ data: new Uint8ClampedArray(w * h * 4), width: w, height: h }) as unknown as ImageData);
    const a = packet(0, 0, 2, 2);
    const b = packet(1, 1, 1, 1);
    painter.push(a);
    painter.push(b);
    expect(painter.flush(ctx)).toBe(a.byteLength + b.byteLength);
    expect(put).toHaveBeenCalledTimes(2);
    expect(put.mock.calls[1].slice(1)).toEqual([1, 1]);
    expect(painter.flush(ctx)).toBe(0);
  });
});

describe("resize marker", () => {
  it("resizes before drawing the packets after it, in order", () => {
    const calls: string[] = [];
    const ctx = { putImageData: () => calls.push("draw") } as unknown as CanvasRenderingContext2D;
    const painter = new FramePainter((w, h) => ({ data: new Uint8ClampedArray(w * h * 4), width: w, height: h }) as unknown as ImageData);
    const marker = new ArrayBuffer(8);
    const v = new DataView(marker);
    v.setUint16(0, 1920, true);
    v.setUint16(2, 1080, true);
    painter.push(packet(0, 0, 1, 1));
    painter.push(marker);
    painter.push(packet(0, 0, 1, 1));
    const bytes = painter.flush(ctx, (w, h) => calls.push(`resize ${w}x${h}`));
    expect(calls).toEqual(["draw", "resize 1920x1080", "draw"]);
    expect(bytes).toBe(12 + 8 + 12);
  });
});
