import { isMac } from "../../lib/platform";

/**
 * Open a link from the terminal — only on Ctrl+click (⌘-click on macOS) and only http(s), for
 * plain-text URLs and for OSC 8 hyperlinks sent by the server alike (spec 7).
 */
export function activateLink(
  event: { ctrlKey: boolean; metaKey?: boolean },
  uri: string,
  open: (uri: string) => void,
  mac = isMac(),
): void {
  const mod = mac ? event.metaKey : event.ctrlKey;
  if (mod && /^https?:\/\//i.test(uri)) open(uri);
}
