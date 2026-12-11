import logoUrl from "../../assets/logo.png";
import { Button, Field, NavRow, Notice, SelectInput } from "../components/ui";
import { useProfilesStore } from "../stores/profilesStore";
import { useRuntimeStore } from "../stores/runtimeStore";
import {
  closePopover,
  type AuthMode,
  type ConnectionState,
  type HipStatus,
  type ProtocolKind,
} from "../lib/ipc";

export type SubView = "profiles" | "bypass" | "activity" | "settings";

function stateLabel(state: ConnectionState): string {
  switch (state) {
    case "disconnected":
      return "Terputus";
    case "authenticating":
      return "Autentikasi SSO";
    case "tunnel_starting":
      return "Menjalankan tunnel";
    case "configuring_network":
      return "Konfigurasi jaringan";
    case "connected":
      return "Terhubung";
    case "reconnecting":
      return "Menyambung ulang";
    case "disconnecting":
      return "Memutus koneksi";
  }
}

function protocolText(protocol: ProtocolKind): string {
  return protocol === "fortinet" ? "Fortinet SSL-VPN" : "GlobalProtect";
}

function authModeText(mode: AuthMode): string {
  switch (mode) {
    case "headless_auto":
      return "Headless + Auto-OTP";
    case "in_app_web_view":
      return "WebView2 SSO";
    case "external_browser":
      return "Browser eksternal";
  }
}

function hipText(status: HipStatus): string {
  switch (status) {
    case "not_applicable":
      return "Tidak berlaku";
    case "pending":
      return "Menunggu";
    case "accepted":
      return "Diterima";
    case "rejected":
      return "Ditolak";
  }
}

function pipelineStage(state: ConnectionState): number {
  switch (state) {
    case "disconnected":
    case "disconnecting":
      return 0;
    case "authenticating":
    case "reconnecting":
      return 1;
    case "tunnel_starting":
    case "configuring_network":
      return 2;
    case "connected":
      return 3;
  }
}

const PIPELINE_STEPS = ["Autentikasi", "Handshake", "Tunnel"] as const;

interface HomePageProps {
  onNavigate: (view: SubView) => void;
}

export function HomePage({ onNavigate }: HomePageProps) {
  const { status, data, error, actionBusy, actionError, refresh, connect, disconnect } =
    useRuntimeStore();
  const { profiles, selectedId, selectProfile } = useProfilesStore();

  const conn = data?.connection;
  const connState: ConnectionState = conn?.state ?? "disconnected";
  const stage = pipelineStage(connState);
  const isConnected = connState === "connected";
  const isInFlight =
    connState === "authenticating" ||
    connState === "tunnel_starting" ||
    connState === "configuring_network" ||
    connState === "reconnecting" ||
    connState === "disconnecting";

  const currentProfile =
    profiles.find((p) => p.id === (conn?.activeProfileId ?? selectedId)) ??
    profiles.find((p) => p.isDefault) ??
    profiles[0] ??
    null;

  const canConnect =
    Boolean(currentProfile) && Boolean(data?.openconnect.detected) && !actionBusy && !isInFlight;

  const message = actionError ?? conn?.lastError ?? null;
  const showFallback =
    currentProfile !== null &&
    (conn?.interactiveFallbackAvailable ||
      (actionError ?? "").toLowerCase().includes("interaktif"));

  const handlePrimary = () => {
    if (isConnected || isInFlight) {
      void disconnect();
    } else if (currentProfile) {
      void connect(currentProfile.id);
    }
  };

  const statusTone = isConnected ? "text-ok" : isInFlight ? "text-warn" : "text-fg";

  return (
    <div className="flex h-full flex-col">
      <header className="flex h-12 shrink-0 items-center justify-between border-b border-line/60 px-4">
        <div className="flex items-baseline gap-2">
          <div className="flex items-center gap-2 self-center">
            <img src={logoUrl} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
            <span className="text-sm font-semibold text-fg">HibuaGate</span>
          </div>
          <span className="font-tabular text-[11px] text-muted">
            v{data?.appVersion ?? "0.1.3"}
          </span>
        </div>
        <button
          type="button"
          onClick={() => void closePopover()}
          aria-label="Tutup panel"
          title="Tutup (Esc)"
          className="flex h-7 w-7 items-center justify-center rounded-md text-muted transition-colors hover:bg-hover hover:text-fg active:bg-press"
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 14 14"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
            aria-hidden="true"
          >
            <path d="M3 3l8 8M11 3l-8 8" />
          </svg>
        </button>
      </header>

      <div className="flex-1 overflow-y-auto px-4 pb-4">
        {status === "error" && error && (
          <>
            <Notice kind="error">{error}</Notice>
            <Button onClick={() => void refresh()} className="mb-2">
              Muat ulang
            </Button>
          </>
        )}

        <section aria-labelledby="status-title" className="pb-4 pt-2">
          <h1
            id="status-title"
            className={`text-3xl font-semibold tracking-tight ${statusTone}`}
          >
            {stateLabel(connState)}
          </h1>
          <p className="mt-1 truncate text-sm text-muted">
            {currentProfile
              ? `${currentProfile.name} · ${authModeText(currentProfile.authMode)}`
              : "Belum ada profil. Buat profil di menu Profil & OTP."}
          </p>
        </section>

        <Button
          variant={isConnected ? "danger" : "accent"}
          onClick={handlePrimary}
          disabled={!isConnected && !isInFlight && !canConnect}
          className="min-h-10 w-full text-sm font-semibold"
        >
          {isConnected
            ? "Putuskan koneksi"
            : isInFlight
              ? "Batalkan"
              : actionBusy
                ? "Memulai..."
                : "Hubungkan"}
        </Button>

        {!data?.openconnect.detected && status === "success" && (
          <Notice kind="error">
            openconnect.exe tidak ditemukan. Pasang OpenConnect v9.x lalu buka ulang panel.
          </Notice>
        )}

        {status === "success" && data && !data.isElevated && (
          <Notice kind="error">
            Berjalan tanpa hak Administrator. Adapter tunnel Wintun, Split-DNS NRPT, dan Bypass tidak dapat diterapkan. Jalankan sebagai Administrator.
          </Notice>
        )}

        {message && (
          <div className="mt-1">
            <Notice kind="error">{message}</Notice>
            {showFallback && currentProfile && (
              <div className="flex flex-wrap gap-2 pb-1">
                <Button
                  disabled={actionBusy || isInFlight}
                  onClick={() => void connect(currentProfile.id, "in_app_web_view")}
                >
                  Buka WebView SSO
                </Button>
                <Button
                  disabled={actionBusy || isInFlight}
                  onClick={() => void connect(currentProfile.id, "external_browser")}
                >
                  Browser eksternal
                </Button>
              </div>
            )}
          </div>
        )}

        <Field label="Profil gateway" htmlFor="active-profile" className="mt-4">
          <SelectInput
            id="active-profile"
            disabled={isConnected || isInFlight || profiles.length === 0}
            value={currentProfile?.id ?? ""}
            onChange={(e) => selectProfile(e.target.value)}
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </SelectInput>
        </Field>

        <ol aria-label="Tahapan koneksi" className="mt-4 grid grid-cols-3 gap-2">
          {PIPELINE_STEPS.map((label, index) => {
            const step = index + 1;
            const done = stage > step || (step === 3 && stage === 3);
            const active = stage === step && stage < 3;
            return (
              <li
                key={label}
                aria-current={active ? "step" : undefined}
                className="flex flex-col gap-1.5"
              >
                <span
                  aria-hidden="true"
                  className={`h-[3px] w-full rounded-full ${
                    done ? "bg-ok" : active ? "bg-accent" : "bg-line"
                  }`}
                />
                <span
                  className={`text-xs ${
                    done ? "text-ok" : active ? "text-fg" : "text-muted"
                  }`}
                >
                  {label}
                  <span className="sr-only">
                    {done ? " (selesai)" : active ? " (berjalan)" : " (menunggu)"}
                  </span>
                </span>
              </li>
            );
          })}
        </ol>

        <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-3 border-t border-line pt-4">
          <div>
            <dt className="text-xs text-muted">IP tunnel</dt>
            <dd className="font-tabular mt-0.5 text-sm">{conn?.tunnelIp ?? "Belum aktif"}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Protokol</dt>
            <dd className="mt-0.5 text-sm">
              {currentProfile ? protocolText(currentProfile.protocol) : "Tidak ada"}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Status HIP</dt>
            <dd
              className={`mt-0.5 text-sm ${
                conn?.hipStatus === "accepted"
                  ? "text-ok"
                  : conn?.hipStatus === "rejected"
                    ? "text-danger"
                    : ""
              }`}
            >
              {hipText(conn?.hipStatus ?? "not_applicable")}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-xs text-muted">Engine</dt>
            <dd
              className={`font-tabular mt-0.5 truncate text-sm ${
                data?.openconnect.detected ? "" : "text-danger"
              }`}
              title={data?.openconnect.path ?? undefined}
            >
              {data?.openconnect.detected
                ? (data.openconnect.version?.replace("OpenConnect version ", "OpenConnect ") ??
                  "Terdeteksi")
                : "Belum terpasang"}
            </dd>
          </div>
        </dl>

        <nav aria-label="Menu" className="-mx-3 mt-4 border-t border-line pt-2">
          <NavRow
            title="Profil & OTP"
            detail={`${profiles.length} profil tersimpan`}
            onClick={() => onNavigate("profiles")}
          />
          <NavRow
            title="Split-tunnel bypass"
            detail="Domain, wildcard, dan subnet"
            onClick={() => onNavigate("bypass")}
          />
          <NavRow
            title="Aktivitas & diagnostik"
            detail="Log tersanitasi dan uji jaringan"
            onClick={() => onNavigate("activity")}
          />
          <NavRow
            title="Pengaturan"
            detail="Auto-Start, pembaruan, keluar"
            onClick={() => onNavigate("settings")}
          />
        </nav>
      </div>
    </div>
  );
}
