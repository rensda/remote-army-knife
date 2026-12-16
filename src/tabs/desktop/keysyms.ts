/** X11 keysyms for VNC: characters directly (Latin-1) or as Unicode keysyms, special keys
 *  from a table. */

export function keysymForChar(ch: string): number {
  const cp = ch.codePointAt(0) ?? 0;
  if ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0xa0 && cp <= 0xff)) return cp;
  return 0x01000000 | cp;
}

const SPECIAL: Record<string, number> = {
  Enter: 0xff0d,
  Tab: 0xff09,
  Escape: 0xff1b,
  Backspace: 0xff08,
  Delete: 0xffff,
  Insert: 0xff63,
  Home: 0xff50,
  End: 0xff57,
  PageUp: 0xff55,
  PageDown: 0xff56,
  ArrowLeft: 0xff51,
  ArrowUp: 0xff52,
  ArrowRight: 0xff53,
  ArrowDown: 0xff54,
  CapsLock: 0xffe5,
  NumLock: 0xff7f,
  ScrollLock: 0xff14,
  Pause: 0xff13,
  PrintScreen: 0xff61,
  ContextMenu: 0xff67,
  AltGraph: 0xfe03,
};

/** Left/right variants by `KeyboardEvent.code`. */
const MODIFIERS: Record<string, [number, number]> = {
  Shift: [0xffe1, 0xffe2],
  Control: [0xffe3, 0xffe4],
  Alt: [0xffe9, 0xffea],
  Meta: [0xffeb, 0xffec],
};

export function keysymFor(key: string, code: string): number | undefined {
  if ([...key].length === 1) return keysymForChar(key);
  const mod = MODIFIERS[key];
  if (mod) return code.endsWith("Right") ? mod[1] : mod[0];
  const f = /^F(\d{1,2})$/.exec(key);
  if (f) {
    const n = Number(f[1]);
    if (n >= 1 && n <= 24) return 0xffbe + n - 1;
  }
  return Object.prototype.hasOwnProperty.call(SPECIAL, key) ? SPECIAL[key] : undefined;
}
