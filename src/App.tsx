import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { installActivityTracking } from "./api";
import ConflictDialog from "./components/ConflictDialog";
import { AboutDialog } from "./dialogs/SimpleDialogs";
import LockHolderNotice from "./components/LockHolderNotice";
import MainWindow from "./layout/MainWindow";
import CreateVault from "./screens/CreateVault";
import Unlock from "./screens/Unlock";
import Welcome from "./screens/Welcome";
import { useTabs } from "./stores/tabs";
import { listenForUpdateEvents } from "./stores/update";
import { listenForAutoLock, listenForVaultEvents, useVault } from "./stores/vault";
import type { LockHolder } from "./types";

type Screen = { kind: "auto" } | { kind: "create" } | { kind: "unlock"; path: string };

export default function App() {
  const { status, settings, refresh, loadSettings } = useVault();
  const hasTabs = useTabs((s) => s.tabs.length > 0);
  const [screen, setScreen] = useState<Screen>({ kind: "auto" });
  const [lockHolder, setLockHolder] = useState<LockHolder | null>(null);
  const [about, setAbout] = useState(false);

  useEffect(() => {
    refresh().catch(() => {});
    loadSettings().catch(() => {});
    const stopTracking = installActivityTracking();
    const subs = [listenForAutoLock(), listenForVaultEvents(), listenForUpdateEvents()];
    return () => {
      stopTracking();
      subs.forEach((s) => s.then((f) => f()).catch(() => {}));
    };
  }, [refresh, loadSettings]);

  // "About RAK" in the native Mac menu: on every screen (Welcome, Unlock, locked too).
  useEffect(() => {
    const un = listen("menu-about", () => setAbout(true)).catch(() => () => {});
    return () => void un.then((f) => f());
  }, []);

  const afterUnlock = async (holder: LockHolder | null) => {
    setLockHolder(holder);
    setScreen({ kind: "auto" });
    await Promise.all([refresh(), loadSettings()]);
  };

  // Opening/creating another vault while one is unlocked: lock first, then show the screen.
  useEffect(() => {
    if (status.unlocked && screen.kind !== "auto") {
      useVault.getState().lock().catch(() => {});
    }
  }, [status.unlocked, screen.kind]);

  const locked = !status.unlocked;

  let lockScreen = null;
  if (locked) {
    const recent = settings?.recentVaults ?? [];
    const target = screen.kind === "unlock" ? screen.path : recent[0];
    let content;
    if (screen.kind === "create") {
      content = <CreateVault onCreated={() => afterUnlock(null)} onCancel={() => setScreen({ kind: "auto" })} />;
    } else if (target) {
      content = (
        <Unlock
          key={target}
          vaultPath={target}
          recent={recent}
          recovery={status.recovery}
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
    lockScreen = <div className="screen">{content}</div>;
  }

  // Open tabs keep their connections while locked: the main window stays mounted, but
  // invisible and inert behind the lock screen (spec 6.4).
  const main = (!locked || hasTabs) && (
    <div className={locked ? "locked-background" : "main-wrap"}>
      {!locked && lockHolder && <LockHolderNotice holder={lockHolder} onDismiss={() => setLockHolder(null)} />}
      <MainWindow
        locked={locked}
        onNewVault={() => setScreen({ kind: "create" })}
        onOpenVault={(path) => setScreen({ kind: "unlock", path })}
      />
    </div>
  );

  return (
    <>
      {main}
      {lockScreen}
      {!locked && <ConflictDialog />}
      {about && <AboutDialog onClose={() => setAbout(false)} />}
    </>
  );
}
