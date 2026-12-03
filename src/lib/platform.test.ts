import { isMac, osName, primaryMod, shortcutLabel } from "./platform";

test("isMac_detects_wkwebview_and_not_windows", () => {
  expect(isMac({ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15" })).toBe(true);
  expect(isMac({ userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/120" })).toBe(false);
});

test("isMac_defaults_to_jsdom_navigator_which_is_not_mac", () => {
  expect(isMac()).toBe(false);
});

test("primaryMod_is_command_on_mac_and_ctrl_elsewhere", () => {
  expect(primaryMod({ ctrlKey: false, metaKey: true }, true)).toBe(true);
  expect(primaryMod({ ctrlKey: true, metaKey: false }, true)).toBe(false);
  expect(primaryMod({ ctrlKey: true, metaKey: false }, false)).toBe(true);
  expect(primaryMod({ ctrlKey: false, metaKey: true }, false)).toBe(false);
});

test("shortcutLabel", () => {
  expect(shortcutLabel("L", true)).toBe("⌘L");
  expect(shortcutLabel("L", false)).toBe("Ctrl+L");
});

test("osName_maps_user_agent_to_mac_or_windows", () => {
  expect(osName({ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15" })).toBe("mac");
  expect(osName({ userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/120" })).toBe("windows");
});
