import type { ITheme } from "@xterm/xterm";
import type { TerminalTheme } from "../../types";

const DARK: ITheme = {
  background: "#0f1115",
  foreground: "#c9d1d9",
  cursor: "#c9d1d9",
  selectionBackground: "#2d4a7a",
  black: "#1e2127",
  red: "#e06c75",
  green: "#98c379",
  yellow: "#e5c07b",
  blue: "#61afef",
  magenta: "#c678dd",
  cyan: "#56b6c2",
  white: "#d7dae0",
  brightBlack: "#5c6370",
  brightRed: "#ff7b86",
  brightGreen: "#b5e890",
  brightYellow: "#ffd68a",
  brightBlue: "#79c0ff",
  brightMagenta: "#de9bf2",
  brightCyan: "#6fd2de",
  brightWhite: "#ffffff",
};

const LIGHT: ITheme = {
  background: "#ffffff",
  foreground: "#1c1f24",
  cursor: "#1c1f24",
  selectionBackground: "#bcd3ff",
  black: "#1c1f24",
  red: "#c4302b",
  green: "#2e7d32",
  yellow: "#8d6e00",
  blue: "#1e5bd6",
  magenta: "#8e24aa",
  cyan: "#00838f",
  white: "#e0e0e0",
  brightBlack: "#5c6370",
  brightRed: "#e53935",
  brightGreen: "#43a047",
  brightYellow: "#b28f00",
  brightBlue: "#2f6fec",
  brightMagenta: "#ab47bc",
  brightCyan: "#0097a7",
  brightWhite: "#f5f5f5",
};

const SOLARIZED: ITheme = {
  background: "#002b36",
  foreground: "#839496",
  cursor: "#93a1a1",
  selectionBackground: "#073642",
  black: "#073642",
  red: "#dc322f",
  green: "#859900",
  yellow: "#b58900",
  blue: "#268bd2",
  magenta: "#d33682",
  cyan: "#2aa198",
  white: "#eee8d5",
  brightBlack: "#586e75",
  brightRed: "#cb4b16",
  brightGreen: "#93a1a1",
  brightYellow: "#839496",
  brightBlue: "#657b83",
  brightMagenta: "#6c71c4",
  brightCyan: "#93a1a1",
  brightWhite: "#fdf6e3",
};

export function xtermTheme(t: TerminalTheme): ITheme {
  return t === "light" ? LIGHT : t === "solarized" ? SOLARIZED : DARK;
}
