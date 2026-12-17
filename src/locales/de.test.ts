import de from "./de.json";

function flatten(o: unknown, prefix = ""): [string, string][] {
  if (typeof o === "string") return [[prefix, o]];
  if (o && typeof o === "object") {
    return Object.entries(o).flatMap(([k, v]) => flatten(v, prefix ? `${prefix}.${k}` : k));
  }
  return [];
}

test("german_texts_use_the_formal_sie", () => {
  const words = /\b(du|dein|deine|deinen|deinem|deiner|dich|dir)\b/i;
  const offenders = flatten(de)
    .filter(([, v]) => words.test(v))
    .map(([k]) => k);
  expect(offenders).toEqual([]);
});
