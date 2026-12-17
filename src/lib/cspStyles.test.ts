import tauriConf from "../../src-tauri/tauri.conf.json";
import indexHtml from "../../index.html?raw";
import { applyInlineStyle, installCspStyles, parseDeclarations } from "./cspStyles";

test("parseDeclarations splits on top-level semicolons only", () => {
  expect(parseDeclarations("color:#ff0000;background-color:#00ff00;")).toEqual([
    ["color", "#ff0000", ""],
    ["background-color", "#00ff00", ""],
  ]);
  expect(parseDeclarations(' Color : red ! important ; --My-Var: a;b ; content: "x;y"')).toEqual([
    ["color", "red", "important"],
    ["--My-Var", "a", ""],
    ["content", '"x;y"', ""],
  ]);
  expect(parseDeclarations("background: url(a;b.png) no-repeat; junk; ;")).toEqual([["background", "url(a;b.png) no-repeat", ""]]);
});

test("applyInlineStyle replaces the inline style like setAttribute", () => {
  const el = document.createElement("span");
  el.style.setProperty("width", "3px");
  applyInlineStyle(el, "color: red; font-weight: bold !important");
  expect(el.style.getPropertyValue("width")).toBe("");
  expect(el.style.getPropertyValue("color")).toBe("red");
  expect(el.style.getPropertyPriority("font-weight")).toBe("important");
});

test("installCspStyles routes style attributes through the CSSOM and nonces new <style> elements", () => {
  const source = document.createElement("style");
  source.nonce = "abc123";
  document.head.appendChild(source);
  const nativeSetAttribute = Element.prototype.setAttribute;
  const applied: string[] = [];
  // Native setAttribute("style") is what the CSP blocks: it must not be reached for HTML elements.
  Element.prototype.setAttribute = function (this: Element, name: string, value: string) {
    applied.push(name);
    nativeSetAttribute.call(this, name, value);
  };
  try {
    installCspStyles();
    const span = document.createElement("span");
    span.setAttribute("style", `${span.getAttribute("style") || ""}color:#123456;`);
    span.setAttribute("style", `${span.getAttribute("style") || ""}background-color:#abcdef;`);
    span.setAttribute("title", "t");
    expect(span.style.color).toBe("rgb(18, 52, 86)");
    expect(span.style.backgroundColor).toBe("rgb(171, 205, 239)");
    expect(span.title).toBe("t");
    expect(applied).toEqual(["title"]);
    expect(document.createElement("style").nonce).toBe("abc123");
    expect(document.createElement("div").nonce).toBe("");
  } finally {
    Element.prototype.setAttribute = nativeSetAttribute;
    source.remove();
  }
});

test("CSP: no 'unsafe-inline' for styles in production; index.html carries the nonce <style>", () => {
  const csp = tauriConf.app.security.csp;
  const styleSrc = csp
    .split(";")
    .map((d) => d.trim())
    .find((d) => d.startsWith("style-src "));
  expect(styleSrc).toBe("style-src 'self'");
  expect(csp).not.toContain("unsafe-inline");
  expect(indexHtml).toMatch(/<style><\/style>/);
});
