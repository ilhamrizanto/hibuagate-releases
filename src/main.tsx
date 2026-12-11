import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/app.css";
import { App } from "./App";
import { isTauriRuntime, popoverReady } from "./lib/ipc";

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("Root container #root tidak ditemukan.");
}

createRoot(rootElement).render(
  <StrictMode>
    <App />
  </StrictMode>
);

// Jendela panel dibuat tersembunyi; ditampilkan setelah frame pertama agar tidak berkedip putih.
if (isTauriRuntime()) {
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      void popoverReady();
    });
  });
}
