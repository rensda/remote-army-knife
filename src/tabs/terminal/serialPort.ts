/**
 * What the terminal does with a serial connect error: the picker opens for "no port yet" and
 * for a port that is not found, but a "not found" right after the user picked one is shown as
 * an error (no endless picker loop).
 */
export function serialErrorAction(code: string, pickedJustNow: boolean): "ask" | "fail" {
  if (code === "serial.port_needed") return "ask";
  if (code === "serial.not_found" && !pickedJustNow) return "ask";
  return "fail";
}
