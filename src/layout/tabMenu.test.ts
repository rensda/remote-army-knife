import type { MenuItem } from "./ContextMenu";
import { tabMenuItems, type TabMenuActions } from "./tabMenu";
import type { Tab } from "../stores/tabs";

const t = (k: string) => k;
const actions = (): TabMenuActions => ({
  send: vi.fn(),
  duplicate: vi.fn(),
  edit: vi.fn(),
  close: vi.fn(),
  closeOthers: vi.fn(),
  openInWindow: vi.fn(),
});
const tab = (p: Partial<Tab>): Tab => ({ id: "t1", sessionId: "s1", protocol: "ssh", title: "web01", state: "connected", ...p });
const ctx = { otherTabs: 2, recording: false };
const labels = (items: { label: string }[]) => items.map((i) => i.label);
const item = (items: MenuItem[], label: string) => items.find((i) => i.label === label);

test("ssh_menu_has_end_session_record_and_font_size", () => {
  const items = tabMenuItems(tab({}), ctx, actions(), t);
  expect(labels(items)).toEqual([
    "tabmenu.end_session",
    "tabmenu.reconnect",
    "tabmenu.record_start",
    "tabmenu.save_font_size",
    "tabmenu.duplicate",
    "tabmenu.open_in_window",
    "tabmenu.edit",
    "tabmenu.close",
    "tabmenu.close_others",
  ]);
  expect(labels(tabMenuItems(tab({}), { ...ctx, recording: true }, actions(), t))).toContain("tabmenu.record_stop");
});

test("rdp_vnc_and_hyperv_menus_have_ctrl_alt_del", () => {
  for (const protocol of ["rdp", "vnc", "hyperv"] as const) {
    const a = actions();
    const items = tabMenuItems(tab({ protocol }), ctx, a, t);
    expect(labels(items)).toContain("tabmenu.ctrl_alt_del");
    expect(labels(items)).not.toContain("tabmenu.record_start");
    item(items, "tabmenu.ctrl_alt_del")!.onSelect();
    expect(a.send).toHaveBeenCalledWith("ctrlAltDel");
  }
  expect(labels(tabMenuItems(tab({}), ctx, actions(), t))).not.toContain("tabmenu.ctrl_alt_del");
});

test("rdp_and_vnc_menus_offer_fullscreen", () => {
  for (const protocol of ["rdp", "vnc"] as const) {
    const a = actions();
    const items = tabMenuItems(tab({ protocol }), ctx, a, t);
    item(items, "tabmenu.fullscreen")!.onSelect();
    expect(a.send).toHaveBeenCalledWith("fullscreen");
  }
  expect(labels(tabMenuItems(tab({}), ctx, actions(), t))).not.toContain("tabmenu.fullscreen");
});

test("vnc_view_only_greys_out_ctrl_alt_del", () => {
  const items = tabMenuItems(tab({ protocol: "vnc", info: { viewOnly: true } }), ctx, actions(), t);
  expect(item(items, "tabmenu.ctrl_alt_del")!.disabled).toBe(true);
});

test("sftp_menu_has_no_recording", () => {
  const l = labels(tabMenuItems(tab({ protocol: "sftp" }), ctx, actions(), t));
  expect(l).not.toContain("tabmenu.record_start");
  expect(l).not.toContain("tabmenu.save_font_size");
});

test("quick_connect_tab_has_no_edit", () => {
  const l = labels(tabMenuItems(tab({ sessionId: null }), ctx, actions(), t));
  expect(l).not.toContain("tabmenu.edit");
  expect(l).not.toContain("tabmenu.save_font_size");
});

test("not_connected_greys_out_end_session_and_ctrl_alt_del", () => {
  const items = tabMenuItems(tab({ protocol: "rdp", state: "disconnected" }), ctx, actions(), t);
  expect(item(items, "tabmenu.end_session")!.disabled).toBe(true);
  expect(item(items, "tabmenu.ctrl_alt_del")!.disabled).toBe(true);
  expect(item(items, "tabmenu.reconnect")!.disabled).toBeFalsy();
  const connected = tabMenuItems(tab({ protocol: "rdp" }), ctx, actions(), t);
  expect(item(connected, "tabmenu.reconnect")!.disabled).toBe(true);
});

test("close_others_is_disabled_without_other_tabs", () => {
  const items = tabMenuItems(tab({}), { ...ctx, otherTabs: 0 }, actions(), t);
  expect(item(items, "tabmenu.close_others")!.disabled).toBe(true);
});

test("entries_call_their_actions", () => {
  const a = actions();
  const items = tabMenuItems(tab({}), ctx, a, t);
  item(items, "tabmenu.end_session")!.onSelect();
  item(items, "tabmenu.duplicate")!.onSelect();
  item(items, "tabmenu.edit")!.onSelect();
  item(items, "tabmenu.close")!.onSelect();
  item(items, "tabmenu.close_others")!.onSelect();
  expect(a.send).toHaveBeenCalledWith("disconnect");
  expect(a.duplicate).toHaveBeenCalled();
  expect(a.edit).toHaveBeenCalled();
  expect(a.close).toHaveBeenCalled();
  expect(a.closeOthers).toHaveBeenCalled();
});

test("open_in_new_window_moves_the_tab", () => {
  const a = actions();
  item(tabMenuItems(tab({ protocol: "rdp" }), ctx, a, t), "tabmenu.open_in_window")!.onSelect();
  expect(a.openInWindow).toHaveBeenCalled();
});

test("a_detached_window_offers_no_new_window_and_no_close_others", () => {
  const l = labels(tabMenuItems(tab({}), { ...ctx, detached: true }, actions(), t));
  expect(l).not.toContain("tabmenu.open_in_window");
  expect(l).not.toContain("tabmenu.close_others");
});

test("mac_ctrl_alt_del_entry_shows_ctrl_option_forward_delete", () => {
  const ua = vi
    .spyOn(navigator, "userAgent", "get")
    .mockReturnValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15");
  try {
    for (const protocol of ["rdp", "vnc"] as const) {
      expect(item(tabMenuItems(tab({ protocol }), ctx, actions(), t), "tabmenu.ctrl_alt_del")?.shortcut).toBe("⌃⌥⌦");
    }
  } finally {
    ua.mockRestore();
  }
  expect(item(tabMenuItems(tab({ protocol: "rdp" }), ctx, actions(), t), "tabmenu.ctrl_alt_del")?.shortcut).toBeUndefined();
});

test("tab menu offers Break for serial only", () => {
  const serial = tabMenuItems(tab({ protocol: "serial" }), ctx, actions(), t);
  expect(labels(serial)).toContain("tabmenu.send_break");
  expect(labels(serial)).toContain("tabmenu.send_password");
  expect(labels(serial)).toContain("tabmenu.record_start");
  for (const protocol of ["ssh", "telnet", "rdp", "vnc", "sftp"] as const) {
    const l = labels(tabMenuItems(tab({ protocol }), ctx, actions(), t));
    expect(l).not.toContain("tabmenu.send_break");
    expect(l).not.toContain("tabmenu.send_password");
  }
});

test("serial break and password are greyed out while not connected and send their commands", () => {
  const off = tabMenuItems(tab({ protocol: "serial", state: "disconnected" }), ctx, actions(), t);
  expect(item(off, "tabmenu.send_break")!.disabled).toBe(true);
  expect(item(off, "tabmenu.send_password")!.disabled).toBe(true);
  const a = actions();
  const on = tabMenuItems(tab({ protocol: "serial" }), ctx, a, t);
  item(on, "tabmenu.send_break")!.onSelect();
  item(on, "tabmenu.send_password")!.onSelect();
  expect(a.send).toHaveBeenCalledWith("sendBreak");
  expect(a.send).toHaveBeenCalledWith("sendPassword");
});

test("a_ping_tab_offers_only_window_edit_and_close", () => {
  for (const protocol of ["ssh", "rdp", "vnc", "telnet", "serial", "hyperv"] as const) {
    expect(labels(tabMenuItems(tab({ protocol, kind: "ping" }), ctx, actions(), t))).toEqual([
      "tabmenu.open_in_window",
      "tabmenu.edit",
      "tabmenu.close",
      "tabmenu.close_others",
    ]);
  }
  expect(labels(tabMenuItems(tab({ kind: "ping" }), { ...ctx, detached: true }, actions(), t))).toEqual([
    "tabmenu.edit",
    "tabmenu.close",
  ]);
});
