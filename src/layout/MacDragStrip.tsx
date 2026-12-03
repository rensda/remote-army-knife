import { useTestBuild } from "../lib/testBuild";

/**
 * Mac only: 28 px strip to drag the window by where the overlay title bar has no toolbar.
 * `floating` lays it over the top of a screen instead of taking room in the layout.
 */
export default function MacDragStrip({ floating = false }: { floating?: boolean }) {
  const testBuild = useTestBuild();
  return (
    <div className={floating ? "mac-drag-strip floating" : "mac-drag-strip"} data-tauri-drag-region>
      {testBuild && (
        <span className="mac-test-build" data-tauri-drag-region>
          TEST-BUILD
        </span>
      )}
    </div>
  );
}
