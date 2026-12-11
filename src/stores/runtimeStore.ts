import { create } from "zustand";
import {
  clearSanitizedLogs,
  connectVpn,
  disconnectVpn,
  extractErrorMessage,
  getRuntimeInfo,
  getSanitizedLogs,
  type AuthMode,
  type ConnectionSnapshot,
  type LogEntry,
  type RuntimeInfo,
} from "../lib/ipc";

export type LoadStatus = "idle" | "loading" | "success" | "error";

interface RuntimeStoreState {
  status: LoadStatus;
  data: RuntimeInfo | null;
  error: string | null;
  actionBusy: boolean;
  actionError: string | null;
  logs: LogEntry[];
  refresh: () => Promise<void>;
  loadLogs: () => Promise<void>;
  clearLogs: () => Promise<void>;
  appendLog: (entry: LogEntry) => void;
  applyConnectionSnapshot: (snapshot: ConnectionSnapshot) => void;
  connect: (profileId: string, authModeOverride?: AuthMode) => Promise<void>;
  disconnect: () => Promise<void>;
}

export const useRuntimeStore = create<RuntimeStoreState>((set) => ({
  status: "idle",
  data: null,
  error: null,
  actionBusy: false,
  actionError: null,
  logs: [],

  refresh: async () => {
    set({ status: "loading", error: null });
    try {
      const info = await getRuntimeInfo();
      set({
        status: "success",
        data: info,
        error: null,
      });
    } catch (err) {
      set({
        status: "error",
        error: extractErrorMessage(err, "Gagal membaca status runtime dari backend Rust."),
      });
    }
  },

  loadLogs: async () => {
    try {
      const entries = await getSanitizedLogs();
      set({ logs: entries });
    } catch {
      // Abaikan jika runtime belum siap
    }
  },

  clearLogs: async () => {
    try {
      await clearSanitizedLogs();
      set({ logs: [] });
    } catch (err) {
      set({
        actionError: extractErrorMessage(err, "Gagal membersihkan log."),
      });
    }
  },

  appendLog: (entry) =>
    set((state) => ({
      logs: [...state.logs.slice(-499), entry],
    })),

  applyConnectionSnapshot: (snapshot) =>
    set((state) => {
      if (!state.data) return state;
      return {
        data: {
          ...state.data,
          connection: snapshot,
        },
        actionError: snapshot.lastError ?? state.actionError,
      };
    }),

  connect: async (profileId, authModeOverride) => {
    set({ actionBusy: true, actionError: null });
    try {
      const snap = await connectVpn(profileId, authModeOverride);
      set((state) => ({
        actionBusy: false,
        actionError: null,
        data: state.data ? { ...state.data, connection: snap } : state.data,
      }));
    } catch (err) {
      set({
        actionBusy: false,
        actionError: extractErrorMessage(err, "Gagal memulai koneksi VPN."),
      });
    }
  },

  disconnect: async () => {
    set({ actionBusy: true, actionError: null });
    try {
      const snap = await disconnectVpn();
      set((state) => ({
        actionBusy: false,
        actionError: null,
        data: state.data ? { ...state.data, connection: snap } : state.data,
      }));
    } catch (err) {
      set({
        actionBusy: false,
        actionError: extractErrorMessage(err, "Gagal memutus koneksi VPN."),
      });
    }
  },
}));
