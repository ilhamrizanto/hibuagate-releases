import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  checkUpdates,
  extractErrorMessage,
  getSettings,
  installUpdate,
  quitApp,
  setAutostart,
  updateSettings,
  type AppSettings,
  type SettingsSnapshot,
  type UpdateCheckResult,
} from "../lib/ipc";
import { useUiStore } from "../stores/uiStore";
import {
  Button,
  Field,
  Notice,
  SectionLabel,
  TextInput,
  ToggleRow,
  ViewShell,
} from "../components/ui";

export function SettingsPage({ onBack }: { onBack: () => void }) {
  const setAutoHideOnConnect = useUiStore((s) => s.setAutoHideOnConnect);
  const [snapshot, setSnapshot] = useState<SettingsSnapshot | null>(null);
  const [draft, setDraft] = useState<AppSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null);
  const [confirmQuit, setConfirmQuit] = useState(false);
  const [feedback, setFeedback] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await getSettings();
      setSnapshot(data);
      setDraft(data.settings);
    } catch (err) {
      setFeedback({
        type: "error",
        text: extractErrorMessage(err, "Gagal memuat pengaturan."),
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleToggleAutostart = async (enabled: boolean) => {
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await setAutostart(enabled);
      setSnapshot(updated);
      setDraft(updated.settings);
      setFeedback({
        type: "success",
        text: updated.autostartEnabled
          ? "Auto-Start Windows (Task Scheduler, elevated) aktif."
          : "Auto-Start Windows dinonaktifkan.",
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: extractErrorMessage(
          err,
          "Gagal mengubah Task Scheduler. Jalankan HibuaGate sebagai Administrator."
        ),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (!draft) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await updateSettings(draft);
      setSnapshot(updated);
      setDraft(updated.settings);
      setAutoHideOnConnect(updated.settings.autoHideOnConnect);
      setFeedback({ type: "success", text: "Pengaturan tersimpan." });
    } catch (err) {
      setFeedback({
        type: "error",
        text: extractErrorMessage(err, "Gagal menyimpan pengaturan."),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    setFeedback(null);
    try {
      setUpdateResult(await checkUpdates());
    } catch (err) {
      setFeedback({
        type: "error",
        text: extractErrorMessage(err, "Gagal memeriksa pembaruan."),
      });
    } finally {
      setCheckingUpdate(false);
    }
  };

  return (
    <ViewShell title="Pengaturan" onBack={onBack}>
      {feedback && <Notice kind={feedback.type}>{feedback.text}</Notice>}

      {loading || !draft || !snapshot ? (
        <p className="py-6 text-sm text-muted">Memuat pengaturan...</p>
      ) : (
        <>
          <ToggleRow
            title="Mulai otomatis saat login Windows"
            description="Tugas HibuaGateAutoStart (hak tertinggi, tanpa UAC) membuka aplikasi langsung di tray."
            checked={snapshot.autostartEnabled}
            disabled={busy}
            onChange={(next) => void handleToggleAutostart(next)}
          />

          <form onSubmit={(e) => void handleSave(e)} className="divide-y divide-line border-t border-line">
            <ToggleRow
              title="Tutup panel setelah terhubung"
              description="Panel menutup sendiri sesaat setelah tunnel aktif."
              checked={draft.autoHideOnConnect}
              onChange={(next) => setDraft({ ...draft, autoHideOnConnect: next })}
            />
            <ToggleRow
              title="Sambung otomatis saat aplikasi dibuka"
              description="Menyambung ke profil default begitu HibuaGate berjalan, termasuk saat Auto-Start."
              checked={draft.autoConnectOnLaunch}
              onChange={(next) => setDraft({ ...draft, autoConnectOnLaunch: next })}
            />
            <ToggleRow
              title="Sambung ulang otomatis"
              description="Menyambung kembali (3 percobaan) bila tunnel putus tanpa Anda menekan Putuskan."
              checked={draft.autoReconnect}
              onChange={(next) => setDraft({ ...draft, autoReconnect: next })}
            />

            <div className="py-3">
              <Field label="Endpoint manifest pembaruan (HTTPS)" htmlFor="updater-endpoint">
                <TextInput
                  id="updater-endpoint"
                  type="url"
                  className="font-tabular"
                  value={draft.updaterEndpoint ?? ""}
                  onChange={(e) =>
                    setDraft({ ...draft, updaterEndpoint: e.target.value || null })
                  }
                  placeholder="Kosongkan untuk default GitHub (ilhamrizanto/hibuagate-releases)"
                />
              </Field>
              <div className="mt-3 flex justify-end">
                <Button type="submit" variant="accent" disabled={busy}>
                  {busy ? "Menyimpan..." : "Simpan"}
                </Button>
              </div>
            </div>
          </form>

          <SectionLabel>Pembaruan</SectionLabel>
          <div className="flex items-center justify-between gap-3">
            <p className="font-tabular text-sm text-muted">Terpasang v{snapshot.appVersion}</p>
            <Button disabled={checkingUpdate} onClick={() => void handleCheckUpdates()}>
              {checkingUpdate ? "Memeriksa..." : "Periksa pembaruan"}
            </Button>
          </div>
          {updateResult && (
            <div className="mt-2 border-y border-line py-2 text-xs" role="status">
              <p className={updateResult.updateAvailable ? "font-semibold text-accent" : ""}>
                {updateResult.message}
              </p>
              {updateResult.releaseNotes && (
                <p className="mt-1 text-muted">{updateResult.releaseNotes}</p>
              )}
              {updateResult.updateAvailable && updateResult.downloadUrl && (
                <div className="mt-2">
                  <Button
                    variant="accent"
                    disabled={installingUpdate}
                    onClick={() => {
                      setInstallingUpdate(true);
                      setFeedback(null);
                      void installUpdate(updateResult.downloadUrl!).catch((err) => {
                        setFeedback({
                          type: "error",
                          text: extractErrorMessage(err, "Gagal memasang pembaruan MSI."),
                        });
                        setInstallingUpdate(false);
                      });
                    }}
                  >
                    {installingUpdate ? "Mengunduh MSI..." : "Unduh & Pasang Pembaruan"}
                  </Button>
                </div>
              )}
            </div>
          )}

          <SectionLabel>Aplikasi</SectionLabel>
          {confirmQuit ? (
            <div role="alert" className="border-y border-danger py-3">
              <p className="text-sm">
                Keluar akan memutus VPN dan memulihkan rute serta DNS. Lanjutkan?
              </p>
              <div className="mt-2 flex gap-2">
                <Button onClick={() => setConfirmQuit(false)}>Batal</Button>
                <Button variant="danger" onClick={() => void quitApp()}>
                  Ya, keluar
                </Button>
              </div>
            </div>
          ) : (
            <Button variant="danger" onClick={() => setConfirmQuit(true)}>
              Keluar dari HibuaGate
            </Button>
          )}
        </>
      )}
    </ViewShell>
  );
}
