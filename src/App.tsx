import { useEffect, useRef, useState } from "react";
import { HomePage, type SubView } from "./pages/HomePage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { BypassPage } from "./pages/BypassPage";
import { ActivityPage } from "./pages/ActivityPage";
import { SettingsPage } from "./pages/SettingsPage";
import { useRuntimeStore } from "./stores/runtimeStore";
import { useProfilesStore } from "./stores/profilesStore";
import { useUiStore } from "./stores/uiStore";
import {
  closePopover,
  getSettings,
  subscribeConnectionState,
  subscribeLogEntries,
} from "./lib/ipc";

type ViewId = "home" | SubView;

/** Jeda singkat agar status "Terhubung" sempat terbaca sebelum panel menutup sendiri. */
const AUTO_HIDE_DELAY_MS = 1500;

export function App() {
  const [view, setView] = useState<ViewId>("home");
  const refresh = useRuntimeStore((s) => s.refresh);
  const loadLogs = useRuntimeStore((s) => s.loadLogs);
  const appendLog = useRuntimeStore((s) => s.appendLog);
  const applyConnectionSnapshot = useRuntimeStore((s) => s.applyConnectionSnapshot);
  const connectionState = useRuntimeStore((s) => s.data?.connection.state);
  const loadProfiles = useProfilesStore((s) => s.loadProfiles);
  const autoHideOnConnect = useUiStore((s) => s.autoHideOnConnect);
  const setAutoHideOnConnect = useUiStore((s) => s.setAutoHideOnConnect);

  const viewRef = useRef<ViewId>(view);
  viewRef.current = view;
  const previousState = useRef(connectionState);

  useEffect(() => {
    void refresh();
    void loadProfiles();
    void loadLogs();
    void getSettings()
      .then((snap) => setAutoHideOnConnect(snap.settings.autoHideOnConnect))
      .catch(() => undefined);

    let unlistenConn: (() => void) | undefined;
    let unlistenLog: (() => void) | undefined;
    let disposed = false;

    void subscribeConnectionState((snap) => applyConnectionSnapshot(snap)).then((fn) => {
      if (disposed) fn();
      else unlistenConn = fn;
    });
    void subscribeLogEntries((entry) => appendLog(entry)).then((fn) => {
      if (disposed) fn();
      else unlistenLog = fn;
    });

    return () => {
      disposed = true;
      unlistenConn?.();
      unlistenLog?.();
    };
  }, [refresh, loadProfiles, loadLogs, applyConnectionSnapshot, appendLog, setAutoHideOnConnect]);

  // Esc: dialog yang sedang terbuka menanganinya sendiri; selain itu kembali, lalu tutup panel.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      if (document.querySelector("[aria-modal='true']")) return;
      if (viewRef.current !== "home") {
        setView("home");
      } else {
        void closePopover();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    const before = previousState.current;
    previousState.current = connectionState;
    if (autoHideOnConnect && before !== "connected" && connectionState === "connected") {
      const timer = window.setTimeout(() => void closePopover(), AUTO_HIDE_DELAY_MS);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [connectionState, autoHideOnConnect]);

  const goHome = () => setView("home");

  return (
    <main className="h-full bg-surface text-fg">
      {view === "home" && <HomePage onNavigate={setView} />}
      {view === "profiles" && <ProfilesPage onBack={goHome} />}
      {view === "bypass" && <BypassPage onBack={goHome} />}
      {view === "activity" && <ActivityPage onBack={goHome} />}
      {view === "settings" && <SettingsPage onBack={goHome} />}
    </main>
  );
}
