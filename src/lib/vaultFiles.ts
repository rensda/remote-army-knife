import { api } from "../api";

// The core opens the file dialogs itself and remembers what was chosen: the commands that take a
// vault path accept nothing else. The returned path is for display only.

export function pickExistingVault(): Promise<string | null> {
  return api.vaultPickExisting();
}

/** `purpose`: what the file is for; the chosen path works for that purpose only. */
export function pickNewVaultLocation(
  purpose: "create" | "export" | "copy" | "audit-export" | "sessions-export",
  defaultName = "connections.rmvault",
): Promise<string | null> {
  return api.vaultPickNew(purpose, defaultName);
}

/** File name without directory and `.rmvault` extension. */
export function vaultName(path: string): string {
  const base = path.split(/[\\/]/).pop() ?? path;
  return base.replace(/\.rmvault$/i, "");
}

/** Default file name of a folder export: the folder name without characters a file name cannot hold. */
export function folderExportName(folderName: string): string {
  const clean = folderName
    // eslint-disable-next-line no-control-regex -- control characters are exactly what is replaced
    .replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_")
    .trim()
    .replace(/[. ]+$/, "");
  return `${clean || "ordner"}.xml`;
}

/** The core's open dialog for a session list file; null when cancelled. */
export function pickSessionsImport(): Promise<string | null> {
  return api.vaultPickNew("sessions-import", "");
}
