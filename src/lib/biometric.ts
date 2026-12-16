import type { BiometricMethod } from "../types";

/** The product name of a biometric method (not translated). */
export function biometricName(method: BiometricMethod | null): string {
  return method === "touchId" ? "Touch ID" : "Windows Hello";
}
