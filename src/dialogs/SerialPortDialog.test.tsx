import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import SerialPortDialog from "./SerialPortDialog";
import { api, ApiError } from "../api";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return {
    ...real,
    api: {
      ...real.api,
      serialListPorts: vi.fn(async () => [
        { name: "/dev/cu.usbserial-1", label: "FTDI USB Serial" },
        { name: "/dev/cu.Bluetooth", label: "" },
      ]),
      serialSetPort: vi.fn(async () => true),
    },
  };
});

beforeEach(() => vi.clearAllMocks());

test("lists the ports with their labels and saves the chosen one", async () => {
  const onChosen = vi.fn();
  const user = userEvent.setup();
  render(<SerialPortDialog sessionId="s1" onChosen={onChosen} onCancel={() => {}} />);
  expect(await screen.findByText("FTDI USB Serial")).toBeInTheDocument();
  await user.click(screen.getByRole("radio", { name: /usbserial-1/ }));
  await user.click(screen.getByRole("button", { name: "Use port" }));
  expect(api.serialSetPort).toHaveBeenCalledWith("s1", "/dev/cu.usbserial-1");
  expect(onChosen).toHaveBeenCalled();
});

test("refresh lists the ports again", async () => {
  const user = userEvent.setup();
  render(<SerialPortDialog sessionId="s1" onChosen={() => {}} onCancel={() => {}} />);
  await screen.findByText("FTDI USB Serial");
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  expect(api.serialListPorts).toHaveBeenCalledTimes(2);
});

test("a port the system does not report can be typed", async () => {
  const onChosen = vi.fn();
  const user = userEvent.setup();
  render(<SerialPortDialog sessionId="s1" onChosen={onChosen} onCancel={() => {}} />);
  await screen.findByText("FTDI USB Serial");
  expect(screen.getByRole("button", { name: "Use port" })).toBeDisabled();
  await user.type(screen.getByLabelText("Other port"), "/dev/ttyS7");
  await user.click(screen.getByRole("button", { name: "Use port" }));
  expect(api.serialSetPort).toHaveBeenCalledWith("s1", "/dev/ttyS7");
  expect(onChosen).toHaveBeenCalled();
});

test("a port declined in the core's question leaves the dialog open to pick another", async () => {
  vi.mocked(api.serialSetPort).mockResolvedValueOnce(false);
  const onChosen = vi.fn();
  const user = userEvent.setup();
  render(<SerialPortDialog sessionId="s1" onChosen={onChosen} onCancel={() => {}} />);
  await screen.findByText("FTDI USB Serial");
  await user.type(screen.getByLabelText("Other port"), "/dev/rfcomm0");
  await user.click(screen.getByRole("button", { name: "Use port" }));
  expect(onChosen).not.toHaveBeenCalled();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  await user.click(screen.getByRole("radio", { name: /usbserial-1/ }));
  await user.click(screen.getByRole("button", { name: "Use port" }));
  expect(onChosen).toHaveBeenCalledWith("/dev/cu.usbserial-1");
});

test("a failing save shows the error and does not continue", async () => {
  vi.mocked(api.serialSetPort).mockRejectedValueOnce(new ApiError("session.not_found"));
  const onChosen = vi.fn();
  const user = userEvent.setup();
  render(<SerialPortDialog sessionId="s1" onChosen={onChosen} onCancel={() => {}} />);
  await screen.findByText("FTDI USB Serial");
  await user.type(screen.getByLabelText("Other port"), "COM3");
  await user.click(screen.getByRole("button", { name: "Use port" }));
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(onChosen).not.toHaveBeenCalled();
});
