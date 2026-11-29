/**
 * A small QR code encoder (byte mode, error correction level M, versions 1–5), enough for a
 * short link. Rendered in the app, so RAK loads nothing from the internet for it.
 * Follows ISO/IEC 18004; structure after Project Nayuki's reference implementation.
 */

/** Versions 1–5 at level M: [total codewords, EC codewords per block, blocks]. */
const LEVEL_M: ReadonlyArray<readonly [number, number, number]> = [
  [26, 10, 1],
  [44, 16, 1],
  [70, 26, 1],
  [100, 18, 2],
  [134, 24, 2],
];

function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z & 0xff;
}

/** Reed–Solomon error correction codewords for `data`. */
export function rsRemainder(data: number[], degree: number): number[] {
  const divisor = new Array<number>(degree).fill(0);
  divisor[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      divisor[j] = gfMul(divisor[j], root);
      if (j + 1 < degree) divisor[j] ^= divisor[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  const result = new Array<number>(degree).fill(0);
  for (const b of data) {
    const factor = b ^ (result.shift() as number);
    result.push(0);
    divisor.forEach((coef, i) => (result[i] ^= gfMul(coef, factor)));
  }
  return result;
}

/** The 15 format bits for level M and `mask` (BCH code, XOR-masked). */
export function formatBits(mask: number): number {
  const data = (0 << 3) | mask; // level M = 00
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}

const MASKS: ReadonlyArray<(x: number, y: number) => boolean> = [
  (x, y) => (x + y) % 2 === 0,
  (_x, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** Data and EC codewords in the order they are placed. */
function codewords(bytes: number[]): { version: number; words: number[] } {
  for (let v = 1; v <= LEVEL_M.length; v++) {
    const [total, ecLen, blocks] = LEVEL_M[v - 1];
    const dataLen = total - ecLen * blocks;
    const bitCap = dataLen * 8;
    if (4 + 8 + bytes.length * 8 > bitCap) continue;
    const bits: number[] = [];
    const put = (val: number, n: number) => {
      for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    put(0b0100, 4);
    put(bytes.length, 8);
    bytes.forEach((b) => put(b, 8));
    put(0, Math.min(4, bitCap - bits.length));
    put(0, (8 - (bits.length % 8)) % 8);
    const data: number[] = [];
    for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
    for (let pad = 0xec; data.length < dataLen; pad ^= 0xec ^ 0x11) data.push(pad);
    // equal-length blocks at level M for versions 1–5: interleave data, then EC
    const per = dataLen / blocks;
    const dataBlocks = Array.from({ length: blocks }, (_, i) => data.slice(i * per, (i + 1) * per));
    const ecBlocks = dataBlocks.map((d) => rsRemainder(d, ecLen));
    const words: number[] = [];
    for (let i = 0; i < per; i++) dataBlocks.forEach((d) => words.push(d[i]));
    for (let i = 0; i < ecLen; i++) ecBlocks.forEach((e) => words.push(e[i]));
    return { version: v, words };
  }
  throw new Error("qr: text too long");
}

/** Penalty score (ISO 18004 rules 1, 2 and 4) to pick the most readable mask. */
function penalty(m: boolean[][]): number {
  const size = m.length;
  let score = 0;
  for (let pass = 0; pass < 2; pass++) {
    for (let a = 0; a < size; a++) {
      let run = 1;
      for (let b = 1; b <= size; b++) {
        const cur = b < size ? (pass ? m[b][a] : m[a][b]) : null;
        const prev = pass ? m[b - 1][a] : m[a][b - 1];
        if (cur === prev) run++;
        else {
          if (run >= 5) score += run - 2;
          run = 1;
        }
      }
    }
  }
  for (let y = 0; y < size - 1; y++)
    for (let x = 0; x < size - 1; x++) {
      const c = m[y][x];
      if (c === m[y][x + 1] && c === m[y + 1][x] && c === m[y + 1][x + 1]) score += 3;
    }
  const dark = m.flat().filter(Boolean).length;
  score += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
  return score;
}

/** The QR matrix for `text` (UTF-8): `m[row][col]`, true = dark. */
export function encodeQr(text: string): boolean[][] {
  const { version, words } = codewords([...new TextEncoder().encode(text)]);
  const size = 17 + 4 * version;
  const base: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const fn: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const setFn = (x: number, y: number, dark: boolean) => {
    base[y][x] = dark;
    fn[y][x] = true;
  };

  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }
  for (const [cx, cy] of [
    [3, 3],
    [size - 4, 3],
    [3, size - 4],
  ]) {
    for (let dy = -4; dy <= 4; dy++)
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        const d = Math.max(Math.abs(dx), Math.abs(dy));
        if (x >= 0 && x < size && y >= 0 && y < size) setFn(x, y, d !== 2 && d !== 4);
      }
  }
  if (version > 1) {
    const pos = [6, size - 7];
    for (const ay of pos)
      for (const ax of pos) {
        if ((ax === 6 && ay === 6) || (ax === 6 && ay === size - 7) || (ax === size - 7 && ay === 6)) continue;
        for (let dy = -2; dy <= 2; dy++)
          for (let dx = -2; dx <= 2; dx++) setFn(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
  }
  const drawFormat = (target: boolean[][], mask: number, mark: boolean) => {
    const bits = formatBits(mask);
    const set = (x: number, y: number, i: number) => {
      target[y][x] = ((bits >>> i) & 1) === 1;
      if (mark) fn[y][x] = true;
    };
    for (let i = 0; i <= 5; i++) set(8, i, i);
    set(8, 7, 6);
    set(8, 8, 7);
    set(7, 8, 8);
    for (let i = 9; i < 15; i++) set(14 - i, 8, i);
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, i);
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, i);
    target[size - 8][8] = true; // dark module
    if (mark) fn[size - 8][8] = true;
  };
  drawFormat(base, 0, true);

  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
        if (!fn[y][x] && i < words.length * 8) {
          base[y][x] = ((words[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
          i++;
        }
      }
    }
  }

  let best: boolean[][] | null = null;
  let bestScore = Infinity;
  MASKS.forEach((mf, mask) => {
    const m = base.map((row, y) => row.map((dark, x) => (fn[y][x] ? dark : dark !== mf(x, y))));
    drawFormat(m, mask, false);
    const s = penalty(m);
    if (s < bestScore) {
      bestScore = s;
      best = m;
    }
  });
  return best as unknown as boolean[][];
}
