import { useEffect, useState, type FormEvent } from "react";
import { useProfilesStore } from "../stores/profilesStore";
import {
  clearProfileTotp,
  extractErrorMessage,
  getProfileTotpPreview,
  type AuthMode,
  type ProfileInput,
  type ProfileSummary,
  type ProtocolKind,
  type TotpPreview,
} from "../lib/ipc";
import { OtpSetupModal } from "../components/OtpSetupModal";
import {
  Button,
  Field,
  Notice,
  SectionLabel,
  SelectInput,
  TextInput,
  ToggleRow,
  ViewShell,
} from "../components/ui";

interface FormDraft {
  name: string;
  protocol: ProtocolKind;
  portalHost: string;
  host: string;
  port: string;
  username: string;
  password: string;
  authMode: AuthMode;
  dnsServers: string;
  dnsSuffixes: string;
  allowInsecureTls: boolean;
}

function emptyDraft(): FormDraft {
  return {
    name: "",
    protocol: "fortinet",
    portalHost: "",
    host: "",
    port: "443",
    username: "",
    password: "",
    authMode: "headless_auto",
    dnsServers: "10.10.11.11, 10.10.11.12",
    dnsSuffixes: ".bps.go.id",
    allowInsecureTls: false,
  };
}

function draftFromProfile(profile: ProfileSummary): FormDraft {
  return {
    name: profile.name,
    protocol: profile.protocol,
    portalHost: profile.portalHost ?? "",
    host: profile.host,
    port: String(profile.port),
    username: profile.username,
    password: "",
    authMode: profile.authMode,
    dnsServers: profile.dnsServers.join(", "),
    dnsSuffixes: profile.dnsSuffixes.join(", "),
    allowInsecureTls: profile.allowInsecureTls,
  };
}

function protocolLabel(protocol: ProtocolKind): string {
  return protocol === "fortinet" ? "Fortinet" : "GlobalProtect";
}

function parseCommaList(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function profileInputFrom(profile: ProfileSummary): ProfileInput {
  return {
    name: profile.name,
    protocol: profile.protocol,
    host: profile.host,
    port: profile.port,
    portalHost: profile.portalHost,
    username: profile.username,
    authMode: profile.authMode,
    dnsServers: profile.dnsServers,
    dnsSuffixes: profile.dnsSuffixes,
    allowInsecureTls: profile.allowInsecureTls,
  };
}

type Feedback = { type: "success" | "error"; text: string } | null;

export function ProfilesPage({ onBack }: { onBack: () => void }) {
  const {
    status,
    profiles,
    selectedId,
    error,
    saving,
    loadProfiles,
    selectProfile,
    addProfile,
    editProfile,
    copyProfile,
    markDefault,
    removeProfile,
  } = useProfilesStore();

  const [mode, setMode] = useState<"list" | "edit">("list");
  const [isCreating, setIsCreating] = useState(false);
  const [draft, setDraft] = useState<FormDraft>(emptyDraft);
  const [feedback, setFeedback] = useState<Feedback>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [otpModalOpen, setOtpModalOpen] = useState(false);
  const [totpPreview, setTotpPreview] = useState<TotpPreview | null>(null);
  const [totpBusy, setTotpBusy] = useState(false);

  const selectedProfile =
    profiles.find((p) => p.id === selectedId) ?? profiles[0] ?? null;

  useEffect(() => {
    if (status === "idle") void loadProfiles();
  }, [status, loadProfiles]);

  useEffect(() => {
    if (mode === "edit" && !isCreating && selectedProfile) {
      setDraft(draftFromProfile(selectedProfile));
    }
  }, [mode, isCreating, selectedProfile]);

  useEffect(() => {
    if (mode !== "edit" || isCreating || !selectedProfile?.secrets.hasTotp) {
      setTotpPreview(null);
      return;
    }
    let cancelled = false;
    const fetchCode = async () => {
      try {
        const preview = await getProfileTotpPreview(selectedProfile.id);
        if (!cancelled) setTotpPreview(preview);
      } catch {
        if (!cancelled) setTotpPreview(null);
      }
    };
    void fetchCode();
    const timer = window.setInterval(() => void fetchCode(), 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [mode, isCreating, selectedProfile]);

  const openList = () => {
    setMode("list");
    setIsCreating(false);
    setConfirmDelete(false);
    setFeedback(null);
  };

  const openEditor = (id: string) => {
    selectProfile(id);
    setIsCreating(false);
    setConfirmDelete(false);
    setFeedback(null);
    setMode("edit");
  };

  const startCreate = () => {
    setIsCreating(true);
    setConfirmDelete(false);
    setFeedback(null);
    setDraft(emptyDraft());
    setMode("edit");
  };

  const fail = (err: unknown, fallback: string) =>
    setFeedback({ type: "error", text: err instanceof Error ? err.message : fallback });

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setFeedback(null);

    const parsedPort = Number(draft.port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setFeedback({ type: "error", text: "Port harus berupa angka antara 1 sampai 65535." });
      return;
    }

    const input: ProfileInput = {
      name: draft.name,
      protocol: draft.protocol,
      host: draft.host,
      port: parsedPort,
      portalHost:
        draft.protocol === "global_protect" && draft.portalHost.trim().length > 0
          ? draft.portalHost.trim()
          : null,
      username: draft.username,
      authMode: draft.authMode,
      dnsServers: parseCommaList(draft.dnsServers),
      dnsSuffixes: parseCommaList(draft.dnsSuffixes),
      allowInsecureTls: draft.allowInsecureTls,
    };

    try {
      if (isCreating) {
        const created = await addProfile(input, draft.password.trim() || undefined);
        setIsCreating(false);
        setDraft(draftFromProfile(created));
        setFeedback({ type: "success", text: `Profil '${created.name}' dibuat.` });
      } else if (selectedProfile) {
        const updated = await editProfile(
          selectedProfile.id,
          input,
          draft.password.trim().length > 0 ? { password: draft.password.trim() } : undefined
        );
        setDraft(draftFromProfile(updated));
        setFeedback({
          type: "success",
          text: "Perubahan tersimpan. Kredensial dienkripsi Windows DPAPI.",
        });
      }
    } catch (err) {
      fail(err, "Gagal menyimpan profil.");
    }
  };

  const handleClearPassword = async () => {
    if (!selectedProfile) return;
    setFeedback(null);
    try {
      await editProfile(selectedProfile.id, profileInputFrom(selectedProfile), {
        clearPassword: true,
      });
      setFeedback({ type: "success", text: "Password dihapus dari DPAPI Vault." });
    } catch (err) {
      fail(err, "Gagal menghapus password.");
    }
  };

  const handleClearTotp = async () => {
    if (!selectedProfile) return;
    setTotpBusy(true);
    setFeedback(null);
    try {
      await clearProfileTotp(selectedProfile.id);
      await loadProfiles();
      setTotpPreview(null);
      setFeedback({ type: "success", text: "OTP dihapus dari DPAPI Vault." });
    } catch (err) {
      setFeedback({ type: "error", text: extractErrorMessage(err, "Gagal menghapus OTP.") });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDuplicate = async () => {
    if (!selectedProfile) return;
    setFeedback(null);
    try {
      const copied = await copyProfile(selectedProfile.id);
      setFeedback({ type: "success", text: `Diduplikasi sebagai '${copied.name}'.` });
    } catch (err) {
      fail(err, "Gagal menduplikasi profil.");
    }
  };

  const handleSetDefault = async () => {
    if (!selectedProfile) return;
    setFeedback(null);
    try {
      await markDefault(selectedProfile.id);
      setFeedback({ type: "success", text: `'${selectedProfile.name}' menjadi profil default.` });
    } catch (err) {
      fail(err, "Gagal menetapkan default.");
    }
  };

  const handleDelete = async () => {
    if (!selectedProfile) return;
    setFeedback(null);
    try {
      await removeProfile(selectedProfile.id);
      openList();
      setFeedback({ type: "success", text: "Profil dan kredensial DPAPI terkait dihapus." });
    } catch (err) {
      fail(err, "Gagal menghapus profil.");
    }
  };

  if (mode === "list") {
    return (
      <ViewShell
        title="Profil & OTP"
        onBack={onBack}
        action={
          <Button variant="accent" onClick={startCreate} className="mr-1 min-h-8">
            Tambah
          </Button>
        }
      >
        {status === "error" && profiles.length === 0 ? (
          <>
            <Notice kind="error">{error ?? "Gagal membaca konfigurasi profil."}</Notice>
            <Button onClick={() => void loadProfiles()}>Muat ulang</Button>
          </>
        ) : status !== "success" && profiles.length === 0 ? (
          <p className="py-6 text-sm text-muted">Memuat profil...</p>
        ) : profiles.length === 0 ? (
          <p className="py-6 text-sm text-muted">
            Belum ada profil. Pilih Tambah untuk membuat profil gateway pertama.
          </p>
        ) : (
          <ul className="-mx-2 divide-y divide-line">
            {profiles.map((profile) => (
              <li key={profile.id}>
                <button
                  type="button"
                  onClick={() => openEditor(profile.id)}
                  className="flex w-full items-center justify-between gap-3 rounded px-2 py-3 text-left transition-colors hover:bg-hover active:bg-press"
                >
                  <span className="min-w-0">
                    <span className="flex items-baseline gap-2">
                      <span className="truncate text-sm text-fg">{profile.name}</span>
                      {profile.isDefault && (
                        <span className="shrink-0 text-xs text-accent">Default</span>
                      )}
                    </span>
                    <span className="font-tabular block truncate text-xs text-muted">
                      {profile.host}:{profile.port}
                    </span>
                    <span className="block truncate text-xs text-muted">
                      {protocolLabel(profile.protocol)} ·{" "}
                      {profile.secrets.hasPassword ? "Password tersimpan" : "Tanpa password"} ·{" "}
                      {profile.secrets.hasTotp ? "OTP aktif" : "Tanpa OTP"}
                    </span>
                  </span>
                  <span aria-hidden="true" className="text-muted">
                    ›
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {feedback && <Notice kind={feedback.type}>{feedback.text}</Notice>}
      </ViewShell>
    );
  }

  return (
    <>
      <ViewShell
        title={isCreating ? "Profil baru" : (selectedProfile?.name ?? "Profil")}
        onBack={openList}
      >
        {feedback && <Notice kind={feedback.type}>{feedback.text}</Notice>}

        {!isCreating && selectedProfile && (
          <div className="flex flex-wrap items-center gap-x-1 gap-y-1 py-2">
            {!selectedProfile.isDefault && (
              <Button variant="text" disabled={saving} onClick={() => void handleSetDefault()}>
                Jadikan default
              </Button>
            )}
            <Button variant="text" disabled={saving} onClick={() => void handleDuplicate()}>
              Duplikasi
            </Button>
            <Button
              variant="text"
              disabled={saving || profiles.length <= 1}
              onClick={() => setConfirmDelete(true)}
              className="text-danger"
            >
              Hapus
            </Button>
          </div>
        )}

        {confirmDelete && selectedProfile && (
          <div role="alert" className="my-2 border-y border-danger py-3">
            <p className="text-sm">
              Hapus <strong>{selectedProfile.name}</strong> beserta kredensial DPAPI-nya?
            </p>
            <div className="mt-2 flex gap-2">
              <Button onClick={() => setConfirmDelete(false)}>Batal</Button>
              <Button variant="danger" disabled={saving} onClick={() => void handleDelete()}>
                Ya, hapus
              </Button>
            </div>
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3 pt-1">
          <Field label="Nama profil" htmlFor="profile-name">
            <TextInput
              id="profile-name"
              required
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              placeholder="BPS Fortinet SSL-VPN"
            />
          </Field>

          <Field label="Protokol" htmlFor="profile-protocol">
            <SelectInput
              id="profile-protocol"
              value={draft.protocol}
              onChange={(e) => setDraft({ ...draft, protocol: e.target.value as ProtocolKind })}
            >
              <option value="fortinet">Fortinet SSL-VPN</option>
              <option value="global_protect">Palo Alto GlobalProtect</option>
            </SelectInput>
          </Field>

          {draft.protocol === "global_protect" && (
            <Field label="Portal host" htmlFor="profile-portal">
              <TextInput
                id="profile-portal"
                className="font-tabular"
                value={draft.portalHost}
                onChange={(e) => setDraft({ ...draft, portalHost: e.target.value })}
                placeholder="vpn.bps.go.id"
              />
            </Field>
          )}

          <div className="grid grid-cols-3 gap-3">
            <Field label="Gateway host" htmlFor="profile-host" className="col-span-2">
              <TextInput
                id="profile-host"
                required
                className="font-tabular"
                value={draft.host}
                onChange={(e) => setDraft({ ...draft, host: e.target.value })}
                placeholder="akses.bps.go.id"
              />
            </Field>
            <Field label="Port" htmlFor="profile-port">
              <TextInput
                id="profile-port"
                type="number"
                min={1}
                max={65535}
                required
                className="font-tabular"
                value={draft.port}
                onChange={(e) => setDraft({ ...draft, port: e.target.value })}
              />
            </Field>
          </div>

          <Field label="Username SSO" htmlFor="profile-username">
            <TextInput
              id="profile-username"
              value={draft.username}
              onChange={(e) => setDraft({ ...draft, username: e.target.value })}
              placeholder="nama.pengguna"
            />
          </Field>

          <Field
            label="Password SSO (DPAPI)"
            htmlFor="profile-password"
            action={
              !isCreating && selectedProfile?.secrets.hasPassword ? (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleClearPassword()}
                  className="text-xs text-danger underline"
                >
                  Hapus tersimpan
                </button>
              ) : undefined
            }
          >
            <TextInput
              id="profile-password"
              type="password"
              autoComplete="new-password"
              value={draft.password}
              onChange={(e) => setDraft({ ...draft, password: e.target.value })}
              placeholder={
                !isCreating && selectedProfile?.secrets.hasPassword
                  ? "Tersimpan (isi untuk mengganti)"
                  : "Masukkan password SSO"
              }
            />
          </Field>

          <Field label="Mode autentikasi" htmlFor="profile-auth-mode">
            <SelectInput
              id="profile-auth-mode"
              value={draft.authMode}
              onChange={(e) => setDraft({ ...draft, authMode: e.target.value as AuthMode })}
            >
              <option value="headless_auto">Headless Auto-Login (+ TOTP)</option>
              <option value="in_app_web_view">In-App SSO (WebView2)</option>
              <option value="external_browser">Browser eksternal</option>
            </SelectInput>
          </Field>

          <Field label="DNS suffix split-DNS" htmlFor="profile-dns-suffixes">
            <TextInput
              id="profile-dns-suffixes"
              className="font-tabular"
              value={draft.dnsSuffixes}
              onChange={(e) => setDraft({ ...draft, dnsSuffixes: e.target.value })}
              placeholder=".bps.go.id"
            />
          </Field>

          <Field label="Server DNS internal (pisahkan koma)" htmlFor="profile-dns-servers">
            <TextInput
              id="profile-dns-servers"
              className="font-tabular"
              value={draft.dnsServers}
              onChange={(e) => setDraft({ ...draft, dnsServers: e.target.value })}
              placeholder="10.10.11.11, 10.10.11.12"
            />
          </Field>

          <ToggleRow
            title="Izinkan sertifikat TLS internal"
            description="Hanya jika gateway memakai sertifikat yang belum terdaftar."
            checked={draft.allowInsecureTls}
            onChange={(next) => setDraft({ ...draft, allowInsecureTls: next })}
          />

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            {isCreating && (
              <Button onClick={openList}>Batal</Button>
            )}
            <Button type="submit" variant="accent" disabled={saving} className="min-w-28">
              {saving ? "Menyimpan..." : isCreating ? "Buat profil" : "Simpan"}
            </Button>
          </div>
        </form>

        {!isCreating && selectedProfile && (
          <section aria-labelledby="totp-heading">
            <SectionLabel>
              <span id="totp-heading">Autentikasi 2FA (Google Authenticator)</span>
            </SectionLabel>
            <p className="text-xs text-muted">
              {selectedProfile.secrets.hasTotp
                ? "Cocokkan kode di bawah dengan HP Anda untuk memastikan jam sinkron."
                : "Impor QR Export Accounts lewat gambar, Ctrl+V, atau kamera. Bisa juga memasukkan Base32 manual."}
            </p>

            {selectedProfile.secrets.hasTotp && totpPreview && (
              <div className="mt-3 border-y border-line py-3">
                <p className="truncate text-xs text-muted">
                  {totpPreview.label ?? selectedProfile.secrets.totpLabel ?? "Akun TOTP aktif"}
                </p>
                <div className="mt-1 flex items-end justify-between gap-3">
                  <p className="font-tabular text-3xl font-semibold tracking-[0.18em] text-accent">
                    {totpPreview.code.length === 6
                      ? `${totpPreview.code.slice(0, 3)} ${totpPreview.code.slice(3)}`
                      : totpPreview.code}
                  </p>
                  <p className="font-tabular pb-1 text-xs text-muted">
                    {totpPreview.remainingSeconds} dtk
                  </p>
                </div>
                <div
                  role="progressbar"
                  aria-label="Sisa waktu kode OTP"
                  aria-valuemin={0}
                  aria-valuemax={totpPreview.period}
                  aria-valuenow={totpPreview.remainingSeconds}
                  className="mt-2 h-[3px] w-full bg-line"
                >
                  <div
                    className={`h-full transition-[width] duration-300 ${
                      totpPreview.remainingSeconds <= 5 ? "bg-danger" : "bg-accent"
                    }`}
                    style={{
                      width: `${Math.max(
                        4,
                        Math.round((totpPreview.remainingSeconds / totpPreview.period) * 100)
                      )}%`,
                    }}
                  />
                </div>
                <p className="font-tabular mt-1 text-xs text-muted">
                  {totpPreview.algorithm} · {totpPreview.digits} digit
                </p>
              </div>
            )}

            <div className="mt-3 flex items-center gap-2">
              <Button onClick={() => setOtpModalOpen(true)}>
                {selectedProfile.secrets.hasTotp ? "Ganti OTP" : "Setup OTP"}
              </Button>
              {selectedProfile.secrets.hasTotp && (
                <Button
                  variant="danger"
                  disabled={totpBusy}
                  onClick={() => void handleClearTotp()}
                >
                  Hapus OTP
                </Button>
              )}
            </div>
          </section>
        )}
      </ViewShell>

      {otpModalOpen && selectedProfile && (
        <OtpSetupModal
          profileId={selectedProfile.id}
          profileName={selectedProfile.name}
          onClose={() => setOtpModalOpen(false)}
          onSaved={(msg) => {
            setOtpModalOpen(false);
            setFeedback({ type: "success", text: msg });
            void loadProfiles();
          }}
        />
      )}
    </>
  );
}
