import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { openUrl } from "@tauri-apps/plugin-opener";
import { AboutDialog } from "./SimpleDialogs";

vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn(async () => {}) }));
vi.mock("@tauri-apps/api/app", () => ({ getVersion: vi.fn(async () => "1.1.0") }));
const { windowTitle } = vi.hoisted(() => ({ windowTitle: vi.fn(async () => "RAK – Remote Army Knife") }));
vi.mock("@tauri-apps/api/window", () => ({ getCurrentWindow: () => ({ title: windowTitle }) }));

beforeEach(() => vi.clearAllMocks());

test("support_button_and_qr_code_lead_to_paypal", async () => {
  render(<AboutDialog onClose={() => {}} />);
  expect(screen.getByRole("img", { name: /QR code.*paypal\.me\/reneleitner/ })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Support with PayPal" }));
  expect(openUrl).toHaveBeenCalledWith("https://paypal.me/reneleitner");
});

test("feature_request_opens_a_mail_with_the_version", async () => {
  render(<AboutDialog onClose={() => {}} />);
  await screen.findByText("Version 1.1.0");
  expect(screen.getByText("rene@leitner.live")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Send a feature request" }));
  expect(openUrl).toHaveBeenCalledWith(
    "mailto:rene@leitner.live?subject=RAK%20Feature%20Request&body=RAK%201.1.0%0A%0A",
  );
});

test("test_build_shows_its_marker", async () => {
  windowTitle.mockResolvedValueOnce("RAK – Remote Army Knife – TEST-BUILD (Updates)");
  render(<AboutDialog onClose={() => {}} />);
  expect(await screen.findByText("RAK – Remote Army Knife – TEST-BUILD (Updates)")).toBeInTheDocument();
});

test("release_build_shows_the_plain_name", async () => {
  render(<AboutDialog onClose={() => {}} />);
  await screen.findByText("Version 1.1.0");
  expect(screen.getByText("RAK – Remote Army Knife")).toBeInTheDocument();
  expect(screen.queryByText(/TEST-BUILD/)).not.toBeInTheDocument();
});
