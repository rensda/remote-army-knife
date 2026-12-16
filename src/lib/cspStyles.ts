/**
 * The app's CSP has `style-src 'self'` without 'unsafe-inline'. That blocks `<style>` elements
 * without the page's nonce and `style` attributes, whether parsed from markup or set with
 * `setAttribute("style", …)`. Style set through the CSSOM (`el.style.color = …`,
 * `el.style.setProperty(…)`, React's `style` prop) is not affected.
 *
 * xterm.js (DOM renderer) uses both blocked kinds: `<style>` elements for theme colours, font,
 * row layout and scrollbar, and `setAttribute("style", …)` for 24-bit and contrast-adjusted cell
 * colours. `installCspStyles` makes both work again:
 * - `<style>` elements created by script get the page's style nonce. Tauri puts a fresh nonce on
 *   every `<style>` of the bundled index.html per load and adds it to the CSP; index.html carries
 *   an empty `<style>` for that. Without a nonce (dev server: no CSP) nothing changes.
 * - `setAttribute("style", v)` on HTML elements applies `v` through the CSSOM.
 */

let installed = false;

/** `color: red; --x: a;b` → [["color", "red", ""], …]; `;` inside quotes or brackets does not split. */
export function parseDeclarations(css: string): [name: string, value: string, priority: string][] {
  const parts: string[] = [];
  let depth = 0;
  let quote = "";
  let start = 0;
  for (let i = 0; i < css.length; i++) {
    const c = css[i];
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "(" || c === "[") depth++;
    else if ((c === ")" || c === "]") && depth > 0) depth--;
    else if (c === ";" && depth === 0) {
      parts.push(css.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(css.slice(start));
  const out: [string, string, string][] = [];
  for (const part of parts) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const raw = part.slice(0, colon).trim();
    const name = raw.startsWith("--") ? raw : raw.toLowerCase();
    let value = part.slice(colon + 1).trim();
    let priority = "";
    const important = /!\s*important\s*$/i.exec(value);
    if (important) {
      priority = "important";
      value = value.slice(0, important.index).trim();
    }
    if (name) out.push([name, value, priority]);
  }
  return out;
}

/** What `el.setAttribute("style", css)` does, through the CSSOM. */
export function applyInlineStyle(el: HTMLElement, css: string): void {
  const style = el.style;
  for (let i = style.length - 1; i >= 0; i--) style.removeProperty(style[i]);
  for (const [name, value, priority] of parseDeclarations(css)) style.setProperty(name, value, priority);
}

/** Once at start, before any library creates `<style>` elements or style attributes. */
export function installCspStyles(doc: Document = document): void {
  if (installed) return;
  installed = true;

  const nativeSetAttribute = Element.prototype.setAttribute;
  HTMLElement.prototype.setAttribute = function (this: HTMLElement, name: string, value: string) {
    if (typeof name === "string" && name.toLowerCase() === "style") applyInlineStyle(this, String(value));
    else nativeSetAttribute.call(this, name, value);
  };

  const nonce = doc.querySelector<HTMLStyleElement>("style[nonce]")?.nonce;
  if (!nonce) return;
  const nativeCreateElement = Document.prototype.createElement;
  Document.prototype.createElement = function (this: Document, tagName: string, options?: ElementCreationOptions) {
    const el = nativeCreateElement.call(this, tagName, options);
    if (el.localName === "style") el.nonce = nonce;
    return el;
  } as Document["createElement"];
}
