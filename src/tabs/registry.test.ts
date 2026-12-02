import RdpTab from "./RdpTab";
import { tabRenderers } from "./registry";

it("hyperv tab uses the RDP view", () => {
  expect(tabRenderers.hyperv).toBe(RdpTab);
});
