import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { installActivityTracking } from "./api";
import ConflictDialog from "./components/ConflictDialog";
import { AboutDialog } from "./dialogs/SimpleDialogs";
import UpdateDialog from "./dialogs/UpdateDialog";
import LockHolderNotice from "./components/LockHolderNotice";
import MacDragStrip from "./layout/MacDragStrip";
import MainWindow from "./layout/MainWindow";
import { lockedAppMenu, publishAppMenu } from "./lib/appMenu";
import { isMac } from "./lib/platform";
import type { MenuEntry } from "./types";
import { pickExistingVault } from "./lib/vaultFiles";
import CreateVault from "./screens/CreateVault";
import Unlock from "./screens/Unlock";
import Welcome from "./screens/Welcome";
import { useOpenModals } from "./stores/openModals";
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
  const [updates, setUpdates] = useState(false);
  const { t, i18n } = useTranslation();
  // Any open modal (About, updates, and the lock screen's own dialogs) disables the native menu.
  const modalOpen = useOpenModals((s) => s.openModals > 0);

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

  // The native Mac menu while no vault is unlocked: About, updates, and the vault items the
  // start screen offers. MainWindow publishes its own model while unlocked, never both.
  useEffect(() => {
    if (!isMac() || !locked) return;
    const startScreen = screen.kind !== "create";
    const { model, handlers } = lockedAppMenu({
      lang: i18n.language,
      t,
      onAbout: () => setAbout(true),
      onUpdates: () => setUpdates(true),
      onNewVault: startScreen ? () => setScreen({ kind: "create" }) : undefined,
      onOpenVault: startScreen
        ? () => {
            void pickExistingVault().then((p) => p && setScreen({ kind: "unlock", path: p }));
          }
        : undefined,
    });
    // Under a modal nothing may act behind it: every item disabled.
    if (modalOpen) {
      const off = (e: MenuEntry): MenuEntry => (e.kind === "item" ? { ...e, enabled: false } : e);
      model.app = model.app.map(off);
      model.menus = model.menus.map((m) => ({ ...m, entries: m.entries.map(off) }));
    }
    publishAppMenu(model, handlers);
  }, [locked, screen.kind, i18n.language, t, modalOpen]);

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
    lockScreen = (
      <>
        {isMac() && <MacDragStrip floating />}
        <div className="screen">{content}</div>
      </>
    );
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
      {updates && <UpdateDialog onClose={() => setUpdates(false)} />}
    </>
  );
}
