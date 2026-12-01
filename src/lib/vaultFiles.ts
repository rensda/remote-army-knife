import { api } from "../api";

// The core opens the file dialogs itself and remembers what was chosen: the commands that take a
// vault path accept nothing else. The returned path is for display only.

export function pickExistingVault(): Promise<string | null> {
  return api.vaultPickExisting();
}

/** `purpose`: what the file is for; the chosen path works for that purpose only. */
export function pickNewVaultLocation(
  purpose: "create" | "export" | "copy" | "audit-export",
  defaultName = "connections.rmvault",
): Promise<string | null> {
  return api.vaultPickNew(purpose, defaultName);
}

/** File name without directory and `.rmvault` extension. */
export function vaultName(path: string): string {
  const base = path.split(/[\\/]/).pop() ?? path;
  return base.replace(/\.rmvault$/i, "");
}
