import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type ConnectionState =
  | "disconnected"
  | "authenticating"
  | "tunnel_starting"
  | "configuring_network"
  | "connected"
  | "reconnecting"
  | "disconnecting";

export type HipStatus = "not_applicable" | "pending" | "accepted" | "rejected";
export type ProtocolKind = "fortinet" | "global_protect";
export type AuthMode = "headless_auto" | "in_app_web_view" | "external_browser";
export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";
export type BypassRuleKind = "domain" | "wildcard_provider" | "cidr";

export interface BypassRule {
  id: string;
  kind: BypassRuleKind;
  value: string;
  enabled: boolean;
  note: string | null;
}

export interface PhysicalGateway {
  nextHop: string;
  interfaceIndex: number;
  interfaceLuid: number;
}

export interface AppliedRouteRecord {
  destinationCidr: string;
  nextHop: string;
  interfaceIndex: number;
}

export interface BypassStateSnapshot {
  enabled: boolean;
  rules: BypassRule[];
  physicalGateway: PhysicalGateway | null;
  activeRoutes: AppliedRouteRecord[];
  activeNrptKeys: string[];
}

export interface AppSettings {
  autoHideOnConnect: boolean;
  autoReconnect: boolean;
  autoConnectOnLaunch: boolean;
  customOpenconnectPath: string | null;
  updaterEndpoint: string | null;
}

export interface SettingsSnapshot {
  settings: AppSettings;
  autostartEnabled: boolean;
  appVersion: string;
}

export interface DiagnosticCheck {
  id: string;
  name: string;
  status: "pass" | "warn" | "fail";
  detail: string;
  latencyMs: number | null;
}

export interface DiagnosticsReport {
  checkedAt: string;
  checks: DiagnosticCheck[];
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  releaseNotes: string | null;
  publishedAt: string | null;
  downloadUrl: string | null;
  hasEd25519Signature: boolean;
  message: string;
}

export interface OpenConnectInfo {
  detected: boolean;
  path: string | null;
  version: string | null;
}

export interface ConnectionSnapshot {
  state: ConnectionState;
  activeProfileId: string | null;
  tunnelIp: string | null;
  hipStatus: HipStatus;
  lastError: string | null;
  interactiveFallbackAvailable: boolean;
}

export interface RuntimeInfo {
  appVersion: string;
  platform: string;
  isElevated: boolean;
  connection: ConnectionSnapshot;
  profileCount: number;
  openconnect: OpenConnectInfo;
}

export interface SecretFlags {
  hasPassword: boolean;
  hasTotp: boolean;
  totpLabel: string | null;
  hasSessionCookie: boolean;
}

export interface ProfileSummary {
  id: string;
  name: string;
  protocol: ProtocolKind;
  isPreset: boolean;
  isDefault: boolean;
  host: string;
  port: number;
  portalHost: string | null;
  username: string;
  authMode: AuthMode;
  dnsServers: string[];
  dnsSuffixes: string[];
  allowInsecureTls: boolean;
  createdAt: string;
  updatedAt: string;
  secrets: SecretFlags;
}

export interface ProfileInput {
  name: string;
  protocol: ProtocolKind;
  host: string;
  port: number;
  portalHost: string | null;
  username: string;
  authMode: AuthMode;
  dnsServers: string[];
  dnsSuffixes: string[];
  allowInsecureTls: boolean;
}

export interface SaveCredentialsInput {
  profileId: string;
  password?: string;
  clearPassword?: boolean;
  clearSessionCookie?: boolean;
}

export interface OtpImportCandidate {
  index: number;
  issuer: string;
  name: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  previewCode: string;
  remainingSeconds: number;
}

export interface TotpPreview {
  code: string;
  remainingSeconds: number;
  period: number;
  digits: number;
  algorithm: TotpAlgorithm;
  label: string | null;
}

export interface SaveManualTotpInput {
  profileId: string;
  secretBase32: string;
  issuer?: string;
  name?: string;
  algorithm?: TotpAlgorithm;
  digits?: number;
  period?: number;
}

export interface LogEntry {
  timestamp: string;
  level: "info" | "warn" | "error" | "debug";
  source: string;
  message: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function extractErrorMessage(err: unknown, fallback: string): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim().length > 0) {
      return msg;
    }
  }
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  if (typeof err === "string" && err.trim().length > 0) {
    return err;
  }
  return fallback;
}

export function extractErrorCode(err: unknown): string | null {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string") {
      return code;
    }
  }
  return null;
}

async function invokeChecked<T>(
  cmd: string,
  args?: Record<string, unknown>
): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(
      "Runtime Tauri tidak terdeteksi. Jalankan aplikasi melalui 'npm run tauri dev'."
    );
  }
  return invoke<T>(cmd, args);
}

export function getRuntimeInfo(): Promise<RuntimeInfo> {
  return invokeChecked<RuntimeInfo>("get_runtime_info");
}

export function connectVpn(
  profileId: string,
  authModeOverride?: AuthMode
): Promise<ConnectionSnapshot> {
  return invokeChecked<ConnectionSnapshot>("connect_vpn", {
    profileId,
    authModeOverride: authModeOverride ?? null,
  });
}

export function disconnectVpn(): Promise<ConnectionSnapshot> {
  return invokeChecked<ConnectionSnapshot>("disconnect_vpn");
}

export function listProfiles(): Promise<ProfileSummary[]> {
  return invokeChecked<ProfileSummary[]>("list_profiles");
}

export function createProfile(input: ProfileInput): Promise<ProfileSummary> {
  return invokeChecked<ProfileSummary>("create_profile", { input });
}

export function updateProfile(
  id: string,
  input: ProfileInput
): Promise<ProfileSummary> {
  return invokeChecked<ProfileSummary>("update_profile", { id, input });
}

export function duplicateProfile(id: string): Promise<ProfileSummary> {
  return invokeChecked<ProfileSummary>("duplicate_profile", { id });
}

export function setDefaultProfile(id: string): Promise<ProfileSummary> {
  return invokeChecked<ProfileSummary>("set_default_profile", { id });
}

export function deleteProfile(id: string): Promise<void> {
  return invokeChecked<void>("delete_profile", { id });
}

export function saveProfileCredentials(
  input: SaveCredentialsInput
): Promise<SecretFlags> {
  return invokeChecked<SecretFlags>("save_profile_credentials", { input });
}

export function parseOtpUri(uri: string): Promise<OtpImportCandidate[]> {
  return invokeChecked<OtpImportCandidate[]>("parse_otp_uri", { uri });
}

export function commitOtpImport(
  profileId: string,
  candidateIndex: number
): Promise<SecretFlags> {
  return invokeChecked<SecretFlags>("commit_otp_import", {
    profileId,
    candidateIndex,
  });
}

export function cancelOtpImport(): Promise<void> {
  return invokeChecked<void>("cancel_otp_import");
}

export function saveManualTotp(
  input: SaveManualTotpInput
): Promise<SecretFlags> {
  return invokeChecked<SecretFlags>("save_manual_totp", { input });
}

export function clearProfileTotp(profileId: string): Promise<SecretFlags> {
  return invokeChecked<SecretFlags>("clear_profile_totp", { profileId });
}

export function getProfileTotpPreview(
  profileId: string
): Promise<TotpPreview | null> {
  return invokeChecked<TotpPreview | null>("get_profile_totp_preview", {
    profileId,
  });
}

export function getSanitizedLogs(): Promise<LogEntry[]> {
  return invokeChecked<LogEntry[]>("get_sanitized_logs");
}

export function clearSanitizedLogs(): Promise<void> {
  return invokeChecked<void>("clear_sanitized_logs");
}

export function getBypassState(): Promise<BypassStateSnapshot> {
  return invokeChecked<BypassStateSnapshot>("get_bypass_state");
}

export function setBypassEnabled(enabled: boolean): Promise<BypassStateSnapshot> {
  return invokeChecked<BypassStateSnapshot>("set_bypass_enabled", { enabled });
}

export function addBypassRule(
  rawValue: string,
  note?: string
): Promise<BypassRule> {
  return invokeChecked<BypassRule>("add_bypass_rule", {
    rawValue,
    note: note ?? null,
  });
}

export function toggleBypassRule(
  id: string,
  enabled: boolean
): Promise<BypassRule> {
  return invokeChecked<BypassRule>("toggle_bypass_rule", { id, enabled });
}

export function deleteBypassRule(id: string): Promise<void> {
  return invokeChecked<void>("delete_bypass_rule", { id });
}

export function refreshBypassRoutes(): Promise<BypassStateSnapshot> {
  return invokeChecked<BypassStateSnapshot>("refresh_bypass_routes");
}

export function getSettings(): Promise<SettingsSnapshot> {
  return invokeChecked<SettingsSnapshot>("get_settings");
}

export function updateSettings(settings: AppSettings): Promise<SettingsSnapshot> {
  return invokeChecked<SettingsSnapshot>("update_settings", { settings });
}

export function setAutostart(enabled: boolean): Promise<SettingsSnapshot> {
  return invokeChecked<SettingsSnapshot>("set_autostart", { enabled });
}

export function runDiagnostics(profileId?: string): Promise<DiagnosticsReport> {
  return invokeChecked<DiagnosticsReport>("run_diagnostics", {
    profileId: profileId ?? null,
  });
}

export function checkUpdates(): Promise<UpdateCheckResult> {
  return invokeChecked<UpdateCheckResult>("check_updates");
}

export function popoverReady(): Promise<void> {
  return invokeChecked<void>("popover_ready");
}

export function closePopover(): Promise<void> {
  return invokeChecked<void>("close_popover");
}

/** Saat true, panel tidak menutup otomatis ketika kehilangan fokus (mis. modal OTP terbuka). */
export function setPopoverPinned(pinned: boolean): Promise<void> {
  return invokeChecked<void>("set_popover_pinned", { pinned });
}

export function quitApp(): Promise<void> {
  return invokeChecked<void>("quit_app");
}

export function installUpdate(downloadUrl: string): Promise<void> {
  return invokeChecked<void>("install_update", { downloadUrl });
}

export async function subscribeConnectionState(
  handler: (snapshot: ConnectionSnapshot) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => undefined;
  }
  return listen<ConnectionSnapshot>("connection:state", (event) => {
    handler(event.payload);
  });
}

export async function subscribeLogEntries(
  handler: (entry: LogEntry) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => undefined;
  }
  return listen<LogEntry>("log:entry", (event) => {
    handler(event.payload);
  });
}
