import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  addBypassRule,
  deleteBypassRule,
  extractErrorMessage,
  getBypassState,
  refreshBypassRoutes,
  setBypassEnabled,
  toggleBypassRule,
  type BypassRuleKind,
  type BypassStateSnapshot,
} from "../lib/ipc";
import {
  Button,
  Field,
  Notice,
  SectionLabel,
  TextInput,
  Toggle,
  ToggleRow,
  ViewShell,
} from "../components/ui";

const QUICK_PROVIDERS = [
  "*.google.com",
  "*.youtube.com",
  "*.cloudflare.com",
  "*.github.com",
] as const;

function kindLabel(kind: BypassRuleKind): string {
  switch (kind) {
    case "domain":
      return "Domain";
    case "wildcard_provider":
      return "Wildcard";
    case "cidr":
      return "CIDR";
  }
}

export function BypassPage({ onBack }: { onBack: () => void }) {
  const [snapshot, setSnapshot] = useState<BypassStateSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [inputValue, setInputValue] = useState("");
  const [noteValue, setNoteValue] = useState("");
  const [feedback, setFeedback] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const loadState = useCallback(async () => {
    setLoading(true);
    try {
      setSnapshot(await getBypassState());
    } catch (err) {
      setFeedback({
        type: "error",
        text: extractErrorMessage(err, "Gagal memuat konfigurasi split-tunnel."),
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadState();
  }, [loadState]);

  const run = async (task: () => Promise<string | void>, fallback: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      const text = await task();
      if (text) setFeedback({ type: "success", text });
    } catch (err) {
      setFeedback({ type: "error", text: extractErrorMessage(err, fallback) });
    } finally {
      setBusy(false);
    }
  };

  const handleToggleGlobal = (enabled: boolean) =>
    run(async () => {
      setSnapshot(await setBypassEnabled(enabled));
      return enabled
        ? "Split-tunnel aktif. Pilih Segarkan rute untuk menerapkan sekarang."
        : "Split-tunnel dinonaktifkan.";
    }, "Gagal mengubah status split-tunnel.");

  const handleAddRule = (event: FormEvent) => {
    event.preventDefault();
    if (!inputValue.trim()) return;
    void run(async () => {
      const created = await addBypassRule(inputValue.trim(), noteValue.trim() || undefined);
      setInputValue("");
      setNoteValue("");
      await loadState();
      return `Aturan '${created.value}' (${kindLabel(created.kind)}) ditambahkan.`;
    }, "Gagal menambahkan aturan bypass.");
  };

  const handleQuickAdd = (provider: string) =>
    run(async () => {
      await addBypassRule(provider, "Preset provider");
      await loadState();
      return `Preset '${provider}' ditambahkan.`;
    }, `Gagal menambahkan '${provider}'.`);

  const handleToggleRule = (id: string, enabled: boolean) =>
    run(async () => {
      await toggleBypassRule(id, enabled);
      await loadState();
    }, "Gagal mengubah status aturan.");

  const handleDeleteRule = (id: string) =>
    run(async () => {
      await deleteBypassRule(id);
      await loadState();
      return "Aturan bypass dihapus.";
    }, "Gagal menghapus aturan bypass.");

  const handleRefreshRoutes = () =>
    run(async () => {
      const updated = await refreshBypassRoutes();
      setSnapshot(updated);
      return `Rekonsiliasi selesai: ${updated.activeRoutes.length} rute IPv4 aktif.`;
    }, "Gagal menerapkan rute. Pastikan HibuaGate berjalan sebagai Administrator.");

  return (
    <ViewShell
      title="Split-tunnel bypass"
      onBack={onBack}
      action={
        <Button disabled={busy} onClick={() => void handleRefreshRoutes()} className="mr-1">
          {busy ? "Memproses..." : "Segarkan rute"}
        </Button>
      }
    >
      {feedback && <Notice kind={feedback.type}>{feedback.text}</Notice>}

      {loading && !snapshot ? (
        <p className="py-6 text-sm text-muted">Memuat aturan dan mendeteksi gateway fisik...</p>
      ) : (
        <>
          <ToggleRow
            title="Split-tunnel aktif"
            description="Domain dan subnet di bawah dikecualikan dari tunnel lewat Win32 IP Helper."
            checked={snapshot?.enabled ?? true}
            disabled={busy}
            onChange={(next) => void handleToggleGlobal(next)}
          />

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-t border-line py-3">
            <div className="min-w-0">
              <dt className="text-xs text-muted">Gateway fisik</dt>
              <dd className="font-tabular mt-0.5 truncate text-sm">
                {snapshot?.physicalGateway
                  ? `${snapshot.physicalGateway.nextHop} (if ${snapshot.physicalGateway.interfaceIndex})`
                  : "Tidak terdeteksi"}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Rute terpasang</dt>
              <dd className="font-tabular mt-0.5 text-sm">
                {snapshot?.activeRoutes.length ?? 0} rute IPv4
              </dd>
            </div>
            <div className="col-span-2 min-w-0">
              <dt className="text-xs text-muted">Split-DNS NRPT</dt>
              <dd className="font-tabular mt-0.5 truncate text-sm">
                {snapshot && snapshot.activeNrptKeys.length > 0
                  ? snapshot.activeNrptKeys.join(", ")
                  : "Aktif otomatis saat VPN terhubung"}
              </dd>
            </div>
          </dl>

          <SectionLabel>Tambah aturan</SectionLabel>
          <form onSubmit={handleAddRule} className="space-y-3">
            <Field label="Domain, wildcard, atau IP/CIDR" htmlFor="bypass-target">
              <TextInput
                id="bypass-target"
                required
                className="font-tabular"
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
                placeholder="d21.team, *.google.com, 192.168.1.0/24"
              />
            </Field>
            <Field label="Catatan (opsional)" htmlFor="bypass-note">
              <TextInput
                id="bypass-note"
                value={noteValue}
                onChange={(e) => setNoteValue(e.target.value)}
                placeholder="Remote desktop atau LAN lokal"
              />
            </Field>
            <div className="flex flex-wrap items-center gap-x-1 gap-y-1">
              <Button type="submit" variant="accent" disabled={busy}>
                Tambah
              </Button>
              <span className="px-1 text-xs text-muted">Preset:</span>
              {QUICK_PROVIDERS.map((provider) => (
                <Button
                  key={provider}
                  variant="text"
                  disabled={busy}
                  onClick={() => void handleQuickAdd(provider)}
                  className="font-tabular min-h-7 px-2 text-xs"
                >
                  {provider}
                </Button>
              ))}
            </div>
          </form>

          <SectionLabel>{`Aturan (${snapshot?.rules.length ?? 0})`}</SectionLabel>
          {!snapshot || snapshot.rules.length === 0 ? (
            <p className="py-2 text-sm text-muted">
              Belum ada aturan. Tambahkan domain, preset wildcard, atau subnet lokal.
            </p>
          ) : (
            <ul className="divide-y divide-line border-y border-line">
              {snapshot.rules.map((rule) => (
                <li key={rule.id} className="flex items-center gap-3 py-2.5">
                  <ToggleLabelled
                    checked={rule.enabled}
                    disabled={busy}
                    labelId={`rule-${rule.id}`}
                    onChange={(next) => void handleToggleRule(rule.id, next)}
                  />
                  <div className="min-w-0 flex-1">
                    <p
                      id={`rule-${rule.id}`}
                      className={`font-tabular truncate text-sm ${
                        rule.enabled ? "text-fg" : "text-muted line-through"
                      }`}
                    >
                      {rule.value}
                    </p>
                    <p className="truncate text-xs text-muted">
                      {kindLabel(rule.kind)}
                      {rule.note ? ` · ${rule.note}` : ""}
                    </p>
                  </div>
                  <Button
                    variant="text"
                    disabled={busy}
                    onClick={() => void handleDeleteRule(rule.id)}
                    className="text-danger"
                    aria-label={`Hapus aturan ${rule.value}`}
                  >
                    Hapus
                  </Button>
                </li>
              ))}
            </ul>
          )}

          {snapshot && snapshot.activeRoutes.length > 0 && (
            <>
              <SectionLabel>{`Rute IPv4 aktif (${snapshot.activeRoutes.length})`}</SectionLabel>
              <ul className="font-tabular max-h-40 divide-y divide-line overflow-y-auto border-y border-line text-xs">
                {snapshot.activeRoutes.map((route) => (
                  <li
                    key={`${route.destinationCidr}-${route.nextHop}`}
                    className="flex justify-between gap-2 py-1.5"
                  >
                    <span>{route.destinationCidr}</span>
                    <span className="text-muted">via {route.nextHop}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
    </ViewShell>
  );
}

function ToggleLabelled({
  checked,
  disabled,
  labelId,
  onChange,
}: {
  checked: boolean;
  disabled: boolean;
  labelId: string;
  onChange: (next: boolean) => void;
}) {
  return <Toggle checked={checked} disabled={disabled} labelledBy={labelId} onChange={onChange} />;
}
