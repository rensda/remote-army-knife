import { useEffect, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";

/** True in the update-test build: the core puts "TEST-BUILD" into the window titles (read once). */
export function useTestBuild(): boolean {
  const [testBuild, setTestBuild] = useState(false);
  useEffect(() => {
    try {
      getCurrentWindow()
        .title()
        .then((title) => setTestBuild(title.includes("TEST-BUILD")))
        .catch(() => {});
    } catch {
      // no window API (tests without a mock)
    }
  }, []);
  return testBuild;
}
