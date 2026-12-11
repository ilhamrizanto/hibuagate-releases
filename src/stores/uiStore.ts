import { create } from "zustand";

interface UiStoreState {
  autoHideOnConnect: boolean;
  setAutoHideOnConnect: (value: boolean) => void;
}

export const useUiStore = create<UiStoreState>((set) => ({
  autoHideOnConnect: true,
  setAutoHideOnConnect: (value) => set({ autoHideOnConnect: value }),
}));
