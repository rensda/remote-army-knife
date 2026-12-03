import { utcText } from "./utcText";

test("utcText_matches_the_core_format", () => {
  expect(utcText(1_767_225_600_000)).toBe("2026-01-01 00:00 UTC");
  // the same instants the core's utc_text test uses
  expect(utcText(0)).toBe("1970-01-01 00:00 UTC");
  expect(utcText(951_782_400_000 + 3_600_000 * 13 + 60_000 * 5)).toBe("2000-02-29 13:05 UTC");
  expect(utcText(-1)).toBe("1970-01-01 00:00 UTC");
});
