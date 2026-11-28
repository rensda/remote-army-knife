import { useEffect, useState } from "react";
import { installActivityTracking } from "./api";
import ConflictDialog from "./components/ConflictDialog";
import LockHolderNotice from "./components/LockHolderNotice";
import MainWindow from "./layout/MainWindow";
import CreateVault from "./screens/CreateVault";
import Unlock from "./screens/Unlock";
import Welcome from "./screens/Welcome";
import { listenForAutoLock, useVault } from "./stores/vault";
import type { LockHolder } from "./types";

type Screen = { kind: "auto" } | { kind: "create" } | { kind: "unlock"; path: string };

export default function App() {
  const { status, settings, refresh, loadSettings } = useVault();
  const [screen, setScreen] = useState<Screen>({ kind: "auto" });
  const [lockHolder, setLockHolder] = useState<LockHolder | null>(null);

  useEffect(() => {
    refresh().catch(() => {});
    loadSettings().catch(() => {});
    const stopTracking = installActivityTracking();
    const unlisten = listenForAutoLock();
    return () => {
      stopTracking();
      unlisten.then((f) => f()).catch(() => {});
    };
  }, [refresh, loadSettings]);

  const afterUnlock = async (holder: LockHolder | null) => {
    setLockHolder(holder);
    setScreen({ kind: "auto" });
    await Promise.all([refresh(), loadSettings()]);
  };

  let content;
  if (status.unlocked) {
    content = (
      <>
        {lockHolder && <LockHolderNotice holder={lockHolder} onDismiss={() => setLockHolder(null)} />}
        <MainWindow
          onNewVault={() => setScreen({ kind: "create" })}
          onOpenVault={(path) => setScreen({ kind: "unlock", path })}
        />
      </>
    );
  } else {
    const recent = settings?.recentVaults ?? [];
    const target = screen.kind === "unlock" ? screen.path : recent[0];
    if (screen.kind === "create") {
      content = (
        <CreateVault onCreated={() => afterUnlock(null)} onCancel={() => setScreen({ kind: "auto" })} />
      );
    } else if (target) {
      content = (
        <Unlock
          key={target}
          vaultPath={target}
          recent={recent}
          onUnlocked={(r) => afterUnlock(r.lockHolder)}
          onSelectVault={(path) => setScreen({ kind: "unlock", path })}
          onCreateNew={() => setScreen({ kind: "create" })}
        />
      );
    } else {
      content = (
        <Welcome
          onCreateNew={() => setScreen({ kind: "create" })}
          onSelectVault={(path) => setScreen({ kind: "unlock", path })}
        />
      );
    }
    content = <div className="screen">{content}</div>;
  }

  // Opening/creating another vault while one is unlocked: lock first, then show the screen.
  useEffect(() => {
    if (status.unlocked && screen.kind !== "auto") {
      useVault.getState().lock().catch(() => {});
    }
  }, [status.unlocked, screen.kind]);

  return (
    <>
      {content}
      <ConflictDialog />
    </>
  );
}
