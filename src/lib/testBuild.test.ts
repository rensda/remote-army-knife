import { renderHook, waitFor } from "@testing-library/react";
import { vi } from "vitest";
import { api } from "../api";
import { useTestBuild } from "./testBuild";

vi.mock("../api", async (orig) => {
  const real = await orig<typeof import("../api")>();
  return { ...real, api: { ...real.api, buildInfo: vi.fn(async () => ({ testBuild: false })) } };
});

beforeEach(() => vi.clearAllMocks());

test("a_test_build_is_what_the_core_reports", async () => {
  vi.mocked(api.buildInfo).mockResolvedValueOnce({ testBuild: true });
  const { result } = renderHook(() => useTestBuild());
  await waitFor(() => expect(result.current).toBe(true));
});

test("no_answer_from_the_core_means_no_test_build", async () => {
  vi.mocked(api.buildInfo).mockRejectedValueOnce(new Error("no core"));
  const { result } = renderHook(() => useTestBuild());
  await waitFor(() => expect(api.buildInfo).toHaveBeenCalled());
  expect(result.current).toBe(false);
});
