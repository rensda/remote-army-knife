/**
 * Open a link from the terminal — only on Ctrl+click and only http(s), for plain-text
 * URLs and for OSC 8 hyperlinks sent by the server alike (spec 7).
 */
export function activateLink(event: { ctrlKey: boolean }, uri: string, open: (uri: string) => void): void {
  if (event.ctrlKey && /^https?:\/\//i.test(uri)) open(uri);
}
