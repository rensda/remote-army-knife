import { open, save } from "@tauri-apps/plugin-dialog";

const FILTERS = [{ name: "RemoteManager vault", extensions: ["rmvault"] }];

export async function pickExistingVault(): Promise<string | null> {
  const r = await open({ multiple: false, directory: false, filters: FILTERS });
  return typeof r === "string" ? r : null;
}

export async function pickNewVaultLocation(defaultName = "connections.rmvault"): Promise<string | null> {
  const r = await save({ defaultPath: defaultName, filters: FILTERS });
  return r ?? null;
}

/** File name without directory and `.rmvault` extension. */
export function vaultName(path: string): string {
  const base = path.split(/[\\/]/).pop() ?? path;
  return base.replace(/\.rmvault$/i, "");
}
