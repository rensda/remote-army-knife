/** POSIX path helpers for remote paths (mirror of src-tauri/src/files/path.rs). */

/** Without the slashes at the end. Not `/\/+$/`: for a path full of slashes, which a server can name, that takes many seconds. */
function trimEnd(path: string): string {
  let end = path.length;
  while (path[end - 1] === "/") end--;
  return path.slice(0, end);
}

export function joinPath(dir: string, name: string): string {
  return `${trimEnd(dir)}/${name}`;
}

export function parentPath(path: string): string {
  const p = trimEnd(path);
  const i = p.lastIndexOf("/");
  return i <= 0 ? "/" : p.slice(0, i);
}
