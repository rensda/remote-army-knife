import { createContext } from "react";

/**
 * Whether the tab pane around a component is the one the user sees. A dialog in a hidden tab
 * is not on screen, so it must not count as an open modal (see stores/openModals).
 */
export const PaneActive = createContext(true);
