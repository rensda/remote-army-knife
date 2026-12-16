import { encodeQr, formatBits, rsRemainder } from "./qr";

// Example from the QR standard tutorials: "HELLO WORLD", version 1-M.
test("reed_solomon_matches_the_standard_example", () => {
  const data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17];
  expect(rsRemainder(data, 10)).toEqual([196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
});

test("format_bits_for_level_m", () => {
  expect(formatBits(0).toString(2).padStart(15, "0")).toBe("101010000010010");
  expect(formatBits(5).toString(2).padStart(15, "0")).toBe("100000011001110");
});

/** Reads a matrix back independently: format → mask → zigzag → bytes. */
function decodeBytes(m: boolean[][]): number[] {
  const size = m.length;
  const version = (size - 17) / 4;
  let fmt = 0;
  for (let i = 0; i <= 5; i++) fmt |= (m[i][8] ? 1 : 0) << i;
  fmt |= (m[7][8] ? 1 : 0) << 6;
  fmt |= (m[8][8] ? 1 : 0) << 7;
  fmt |= (m[8][7] ? 1 : 0) << 8;
  for (let i = 9; i < 15; i++) fmt |= (m[8][14 - i] ? 1 : 0) << i;
  const mask = ((fmt ^ 0x5412) >> 10) & 7;
  const masks = [
    (x: number, y: number) => (x + y) % 2 === 0,
    (_x: number, y: number) => y % 2 === 0,
    (x: number) => x % 3 === 0,
    (x: number, y: number) => (x + y) % 3 === 0,
    (x: number, y: number) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x: number, y: number) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x: number, y: number) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
    (x: number, y: number) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
  ];
  const align = version === 1 ? [] : [6, size - 7];
  const isFunction = (x: number, y: number) => {
    if (x === 6 || y === 6) return true;
    if ((x < 9 && y < 9) || (x < 9 && y >= size - 8) || (x >= size - 8 && y < 9)) return true;
    return align.some((ay) =>
      align.some(
        (ax) =>
          !(ax === 6 && ay === 6) &&
          !(ax === 6 && ay === size - 7) &&
          !(ax === size - 7 && ay === 6) &&
          Math.abs(x - ax) <= 2 &&
          Math.abs(y - ay) <= 2,
      ),
    );
  };
  const bits: number[] = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
        if (!isFunction(x, y)) bits.push(m[y][x] !== masks[mask](x, y) ? 1 : 0);
      }
    }
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  return bytes;
}

test("encodes_the_support_link_in_byte_mode", () => {
  const text = "https://paypal.me/reneleitner";
  const m = encodeQr(text);
  expect(m.length).toBe(29); // version 3
  // finder corners and the dark module
  expect(m[0][0] && m[0][6] && m[6][0] && m[6][6] && m[3][3]).toBe(true);
  expect(m[1][1]).toBe(false);
  expect(m[0][28] && m[28][0]).toBe(true);
  expect(m[29 - 8][8]).toBe(true);
  // timing pattern
  for (let i = 8; i < 21; i++) expect(m[6][i]).toBe(i % 2 === 0);

  const bytes = decodeBytes(m);
  // 0100 (byte mode) + 8-bit length, then the text
  const bits = bytes.map((b) => b.toString(2).padStart(8, "0")).join("");
  expect(bits.slice(0, 4)).toBe("0100");
  const len = parseInt(bits.slice(4, 12), 2);
  expect(len).toBe(text.length);
  const out: number[] = [];
  for (let i = 0; i < len; i++) out.push(parseInt(bits.slice(12 + i * 8, 20 + i * 8), 2));
  expect(String.fromCharCode(...out)).toBe(text);
  // error correction codewords follow the 44 data codewords
  expect(bytes.slice(44, 70)).toEqual(rsRemainder(bytes.slice(0, 44), 26));
});

test("too_long_text_is_rejected", () => {
  expect(() => encodeQr("x".repeat(200))).toThrow();
});
