import { create } from "zustand";
import {
  createProfile,
  deleteProfile,
  duplicateProfile,
  extractErrorMessage,
  listProfiles,
  saveProfileCredentials,
  setDefaultProfile,
  updateProfile,
  type ProfileInput,
  type ProfileSummary,
  type SaveCredentialsInput,
} from "../lib/ipc";

export type LoadStatus = "idle" | "loading" | "success" | "error";

interface ProfilesStoreState {
  status: LoadStatus;
  profiles: ProfileSummary[];
  selectedId: string | null;
  error: string | null;
  saving: boolean;
  loadProfiles: () => Promise<void>;
  selectProfile: (id: string) => void;
  addProfile: (input: ProfileInput, password?: string) => Promise<ProfileSummary>;
  editProfile: (
    id: string,
    input: ProfileInput,
    credentials?: Omit<SaveCredentialsInput, "profileId">
  ) => Promise<ProfileSummary>;
  copyProfile: (id: string) => Promise<ProfileSummary>;
  markDefault: (id: string) => Promise<void>;
  removeProfile: (id: string) => Promise<void>;
}

export const useProfilesStore = create<ProfilesStoreState>((set, get) => ({
  status: "idle",
  profiles: [],
  selectedId: null,
  error: null,
  saving: false,

  loadProfiles: async () => {
    set({ status: "loading", error: null });
    try {
      const items = await listProfiles();
      const currentSelected = get().selectedId;
      const stillExists = items.some((p) => p.id === currentSelected);
      const nextSelected = stillExists
        ? currentSelected
        : (items.find((p) => p.isDefault)?.id ?? items[0]?.id ?? null);

      set({
        status: "success",
        profiles: items,
        selectedId: nextSelected,
        error: null,
      });
    } catch (err) {
      set({
        status: "error",
        error: extractErrorMessage(err, "Gagal memuat daftar profil VPN."),
      });
    }
  },

  selectProfile: (id) => set({ selectedId: id }),

  addProfile: async (input, password) => {
    set({ saving: true, error: null });
    try {
      let created = await createProfile(input);
      if (password && password.length > 0) {
        const secrets = await saveProfileCredentials({
          profileId: created.id,
          password,
        });
        created = { ...created, secrets };
      }
      const items = await listProfiles();
      set({
        profiles: items,
        selectedId: created.id,
        saving: false,
      });
      return created;
    } catch (err) {
      const message = extractErrorMessage(err, "Gagal membuat profil baru.");
      set({ saving: false, error: message });
      throw new Error(message);
    }
  },

  editProfile: async (id, input, credentials) => {
    set({ saving: true, error: null });
    try {
      let updated = await updateProfile(id, input);
      if (
        credentials &&
        (credentials.password ||
          credentials.clearPassword ||
          credentials.clearSessionCookie)
      ) {
        const secrets = await saveProfileCredentials({
          profileId: id,
          ...credentials,
        });
        updated = { ...updated, secrets };
      }
      const items = await listProfiles();
      set({
        profiles: items,
        selectedId: updated.id,
        saving: false,
      });
      return updated;
    } catch (err) {
      const message = extractErrorMessage(err, "Gagal menyimpan perubahan profil.");
      set({ saving: false, error: message });
      throw new Error(message);
    }
  },

  copyProfile: async (id) => {
    set({ saving: true, error: null });
    try {
      const copied = await duplicateProfile(id);
      const items = await listProfiles();
      set({
        profiles: items,
        selectedId: copied.id,
        saving: false,
      });
      return copied;
    } catch (err) {
      const message = extractErrorMessage(err, "Gagal menduplikasi profil.");
      set({ saving: false, error: message });
      throw new Error(message);
    }
  },

  markDefault: async (id) => {
    set({ saving: true, error: null });
    try {
      await setDefaultProfile(id);
      const items = await listProfiles();
      set({ profiles: items, saving: false });
    } catch (err) {
      const message = extractErrorMessage(err, "Gagal menetapkan profil default.");
      set({ saving: false, error: message });
      throw new Error(message);
    }
  },

  removeProfile: async (id) => {
    set({ saving: true, error: null });
    try {
      await deleteProfile(id);
      const items = await listProfiles();
      const nextSelected =
        items.find((p) => p.isDefault)?.id ?? items[0]?.id ?? null;
      set({
        profiles: items,
        selectedId: nextSelected,
        saving: false,
      });
    } catch (err) {
      const message = extractErrorMessage(err, "Gagal menghapus profil.");
      set({ saving: false, error: message });
      throw new Error(message);
    }
  },
}));
