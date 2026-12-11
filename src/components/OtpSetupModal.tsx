import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import {
  cancelOtpImport,
  commitOtpImport,
  extractErrorMessage,
  parseOtpUri,
  saveManualTotp,
  setPopoverPinned,
  type OtpImportCandidate,
  type TotpAlgorithm,
} from "../lib/ipc";
import { decodeQrFromImageBlob, decodeQrFromVideo } from "../lib/qrDecoder";
import { Button, Field, Notice, SelectInput, TextArea, TextInput, ViewShell } from "./ui";

type SetupTab = "image" | "webcam" | "manual";

const TABS: readonly { id: SetupTab; label: string }[] = [
  { id: "image", label: "Gambar / Ctrl+V" },
  { id: "webcam", label: "Kamera" },
  { id: "manual", label: "Manual" },
];

interface OtpSetupModalProps {
  profileId: string;
  profileName: string;
  onClose: () => void;
  onSaved: (message: string) => void;
}

export function OtpSetupModal({ profileId, profileName, onClose, onSaved }: OtpSetupModalProps) {
  const [activeTab, setActiveTab] = useState<SetupTab>("image");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [candidates, setCandidates] = useState<OtpImportCandidate[] | null>(null);
  const [selectedIndex, setSelectedIndex] = useState(0);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const [cameraActive, setCameraActive] = useState(false);

  const [manualInput, setManualInput] = useState("");
  const [manualIssuer, setManualIssuer] = useState("SSO BPS");
  const [manualAccount, setManualAccount] = useState("");
  const [manualAlgorithm, setManualAlgorithm] = useState<TotpAlgorithm>("SHA1");
  const [manualDigits, setManualDigits] = useState(6);
  const [manualPeriod, setManualPeriod] = useState(30);

  // Selama modal terbuka, panel tidak boleh menutup saat pengguna alt-tab mengambil screenshot QR
  // atau saat WebView2 menampilkan prompt izin kamera.
  useEffect(() => {
    void setPopoverPinned(true).catch(() => undefined);
    return () => {
      void setPopoverPinned(false).catch(() => undefined);
    };
  }, []);

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) track.stop();
      streamRef.current = null;
    }
    if (videoRef.current) videoRef.current.srcObject = null;
    setCameraActive(false);
  }, []);

  const handleClose = useCallback(() => {
    stopCamera();
    void cancelOtpImport().catch(() => undefined);
    onClose();
  }, [onClose, stopCamera]);

  const handleDecodedUri = useCallback(
    async (uri: string) => {
      setBusy(true);
      setError(null);
      try {
        const list = await parseOtpUri(uri);
        stopCamera();
        setCandidates(list);
        setSelectedIndex(0);
      } catch (err) {
        setError(
          extractErrorMessage(err, "QR terbaca, tetapi bukan format OTP Google Authenticator yang valid.")
        );
      } finally {
        setBusy(false);
      }
    },
    [stopCamera]
  );

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        handleClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      stopCamera();
    };
  }, [handleClose, stopCamera]);

  useEffect(() => {
    if (activeTab !== "image" || candidates !== null) return;
    const onPaste = (event: ClipboardEvent) => {
      const items = event.clipboardData?.items;
      if (!items) return;
      for (const item of items) {
        if (item.type.startsWith("image/")) {
          const blob = item.getAsFile();
          if (blob) {
            event.preventDefault();
            setBusy(true);
            setError(null);
            void decodeQrFromImageBlob(blob)
              .then((uri) => handleDecodedUri(uri))
              .catch((err) => {
                setBusy(false);
                setError(extractErrorMessage(err, "Gagal membaca QR dari gambar clipboard."));
              });
          }
          break;
        }
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [activeTab, candidates, handleDecodedUri]);

  const startCamera = async () => {
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError("Kamera tidak didukung di sini. Gunakan tab Gambar / Ctrl+V.");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
        audio: false,
      });
      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      setCameraActive(true);
      scanTimerRef.current = window.setInterval(() => {
        if (!videoRef.current || !canvasRef.current) return;
        const decoded = decodeQrFromVideo(videoRef.current, canvasRef.current);
        if (decoded) {
          stopCamera();
          void handleDecodedUri(decoded);
        }
      }, 180);
    } catch (err) {
      stopCamera();
      setError(
        extractErrorMessage(err, "Kamera tidak dapat diakses atau izin ditolak. Gunakan tab Gambar / Ctrl+V.")
      );
    }
  };

  const handleImageUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      await handleDecodedUri(await decodeQrFromImageBlob(file));
    } catch (err) {
      setBusy(false);
      setError(extractErrorMessage(err, "Gagal membaca QR dari file gambar."));
    }
  };

  const handleManualSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = manualInput.trim();
    if (!trimmed) {
      setError("Masukkan URI otpauth://, otpauth-migration://, atau Base32 Secret Key.");
      return;
    }
    const lower = trimmed.toLowerCase();
    if (lower.startsWith("otpauth://") || lower.startsWith("otpauth-migration://")) {
      await handleDecodedUri(trimmed);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await saveManualTotp({
        profileId,
        secretBase32: trimmed,
        issuer: manualIssuer.trim() || undefined,
        name: manualAccount.trim() || undefined,
        algorithm: manualAlgorithm,
        digits: manualDigits,
        period: manualPeriod,
      });
      onSaved("TOTP manual tersimpan terenkripsi di Windows DPAPI Vault.");
    } catch (err) {
      setError(extractErrorMessage(err, "Gagal menyimpan TOTP manual."));
    } finally {
      setBusy(false);
    }
  };

  const handleCommitCandidate = async () => {
    if (!candidates) return;
    setBusy(true);
    setError(null);
    try {
      await commitOtpImport(profileId, selectedIndex);
      const picked = candidates[selectedIndex];
      const label = picked ? [picked.issuer, picked.name].filter(Boolean).join(" / ") : "Akun terpilih";
      onSaved(`OTP '${label}' tersimpan ke DPAPI Vault. Akun lain dibuang dari memori.`);
    } catch (err) {
      setError(extractErrorMessage(err, "Gagal menyimpan akun OTP terpilih."));
    } finally {
      setBusy(false);
    }
  };

  const switchTab = (tab: SetupTab) => {
    if (tab !== "webcam") stopCamera();
    setError(null);
    setActiveTab(tab);
  };

  const manualIsUri = manualInput.trim().toLowerCase().startsWith("otpauth");

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Import OTP Google Authenticator"
      className="fixed inset-0 z-50 bg-surface"
    >
      <ViewShell title={`Import OTP · ${profileName}`} onBack={handleClose}>
        {error && <Notice kind="error">{error}</Notice>}

        {candidates ? (
          <div className="pt-2">
            <h2 className="text-sm font-semibold">
              Pilih 1 akun SSO ({candidates.length} akun terdeteksi)
            </h2>
            <p className="mt-1 text-xs text-muted">
              Hanya akun yang dipilih yang dienkripsi ke DPAPI Vault. Akun lain langsung dihapus
              dari memori.
            </p>

            <div
              role="radiogroup"
              aria-label="Daftar akun OTP hasil scan"
              className="mt-3 divide-y divide-line border-y border-line"
            >
              {candidates.map((item) => (
                <label
                  key={item.index}
                  className="flex items-center justify-between gap-3 py-2.5 transition-colors hover:bg-hover"
                >
                  <span className="flex min-w-0 items-start gap-3">
                    <input
                      type="radio"
                      name="otp-candidate"
                      checked={selectedIndex === item.index}
                      onChange={() => setSelectedIndex(item.index)}
                      className="mt-1 h-4 w-4"
                    />
                    <span className="min-w-0">
                      <span className="block truncate text-sm">{item.issuer || "Tanpa issuer"}</span>
                      <span className="block truncate text-xs text-muted">
                        {item.name || "Akun TOTP"}
                      </span>
                      <span className="font-tabular block text-xs text-muted">
                        {item.algorithm} · {item.digits} digit · {item.period} dtk
                      </span>
                    </span>
                  </span>
                  <span className="shrink-0 text-right">
                    <span className="font-tabular block text-base font-semibold text-accent">
                      {item.previewCode}
                    </span>
                    <span className="font-tabular block text-xs text-muted">
                      {item.remainingSeconds} dtk
                    </span>
                  </span>
                </label>
              ))}
            </div>

            <div className="mt-4 flex justify-between gap-2">
              <Button
                disabled={busy}
                onClick={() => {
                  setCandidates(null);
                  setError(null);
                  void cancelOtpImport().catch(() => undefined);
                }}
              >
                Pindai ulang
              </Button>
              <Button variant="accent" disabled={busy} onClick={() => void handleCommitCandidate()}>
                {busy ? "Menyimpan..." : "Simpan akun terpilih"}
              </Button>
            </div>
          </div>
        ) : (
          <div className="pt-2">
            <div
              role="tablist"
              aria-label="Metode import OTP"
              className="grid grid-cols-3 rounded border border-line p-0.5 text-xs"
            >
              {TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  onClick={() => switchTab(tab.id)}
                  className={`min-h-8 rounded px-1 transition-colors ${
                    activeTab === tab.id
                      ? "bg-press font-semibold text-fg"
                      : "text-muted hover:bg-hover hover:text-fg"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {activeTab === "image" && (
              <div className="pt-4">
                <p className="text-sm">Unggah gambar QR atau tekan Ctrl+V untuk menempel screenshot.</p>
                <p className="mt-1 text-xs text-muted">
                  Mendukung QR Export Accounts Google Authenticator (otpauth-migration) dan QR
                  standar otpauth://totp. Format PNG, JPG, atau WebP.
                </p>
                <label
                  htmlFor="qr-file-upload"
                  className="mt-3 inline-flex min-h-8 items-center rounded border border-transparent bg-accent px-3.5 py-1 text-sm text-onaccent transition-colors hover:bg-accentstrong"
                >
                  {busy ? "Memproses..." : "Pilih gambar QR"}
                  <input
                    id="qr-file-upload"
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    disabled={busy}
                    onChange={(e) => void handleImageUpload(e)}
                    className="sr-only"
                  />
                </label>
              </div>
            )}

            {activeTab === "webcam" && (
              <div className="pt-4">
                <p className="text-xs text-muted">
                  Di Google Authenticator pilih Transfer accounts, lalu Export accounts, dan arahkan
                  QR ke kamera PC.
                </p>
                <div className="mt-3 border border-line">
                  <video
                    ref={videoRef}
                    playsInline
                    muted
                    className={`aspect-video w-full object-cover ${cameraActive ? "block" : "hidden"}`}
                  />
                  {!cameraActive && (
                    <p className="flex aspect-video items-center justify-center px-4 text-center text-xs text-muted">
                      Kamera belum aktif.
                    </p>
                  )}
                  <canvas ref={canvasRef} className="hidden" />
                </div>
                <div className="mt-3 flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => switchTab("image")}
                    className="text-xs text-muted underline hover:text-fg"
                  >
                    PC tanpa kamera? Pakai gambar
                  </button>
                  {cameraActive ? (
                    <Button variant="danger" onClick={stopCamera}>
                      Hentikan kamera
                    </Button>
                  ) : (
                    <Button variant="accent" disabled={busy} onClick={() => void startCamera()}>
                      Aktifkan kamera
                    </Button>
                  )}
                </div>
              </div>
            )}

            {activeTab === "manual" && (
              <form onSubmit={(e) => void handleManualSubmit(e)} className="space-y-3 pt-4">
                <Field label="URI otpauth://, otpauth-migration://, atau Base32" htmlFor="otp-manual-secret">
                  <TextArea
                    id="otp-manual-secret"
                    rows={3}
                    required
                    className="font-tabular text-xs"
                    value={manualInput}
                    onChange={(e) => setManualInput(e.target.value)}
                    placeholder="JBSWY3DPEHPK3PXP atau otpauth-migration://offline?data=..."
                  />
                </Field>

                {!manualIsUri && (
                  <>
                    <div className="grid grid-cols-2 gap-3">
                      <Field label="Issuer" htmlFor="otp-manual-issuer">
                        <TextInput
                          id="otp-manual-issuer"
                          value={manualIssuer}
                          onChange={(e) => setManualIssuer(e.target.value)}
                        />
                      </Field>
                      <Field label="Nama akun" htmlFor="otp-manual-account">
                        <TextInput
                          id="otp-manual-account"
                          value={manualAccount}
                          onChange={(e) => setManualAccount(e.target.value)}
                          placeholder="nama@bps.go.id"
                        />
                      </Field>
                    </div>
                    <div className="grid grid-cols-3 gap-3">
                      <Field label="Algoritma" htmlFor="otp-manual-algo">
                        <SelectInput
                          id="otp-manual-algo"
                          value={manualAlgorithm}
                          onChange={(e) => setManualAlgorithm(e.target.value as TotpAlgorithm)}
                        >
                          <option value="SHA1">SHA1</option>
                          <option value="SHA256">SHA256</option>
                          <option value="SHA512">SHA512</option>
                        </SelectInput>
                      </Field>
                      <Field label="Digit" htmlFor="otp-manual-digits">
                        <SelectInput
                          id="otp-manual-digits"
                          value={manualDigits}
                          onChange={(e) => setManualDigits(Number(e.target.value))}
                        >
                          <option value={6}>6</option>
                          <option value={8}>8</option>
                        </SelectInput>
                      </Field>
                      <Field label="Periode (dtk)" htmlFor="otp-manual-period">
                        <TextInput
                          id="otp-manual-period"
                          type="number"
                          min={10}
                          max={120}
                          className="font-tabular"
                          value={manualPeriod}
                          onChange={(e) => setManualPeriod(Number(e.target.value))}
                        />
                      </Field>
                    </div>
                  </>
                )}

                <div className="flex justify-end">
                  <Button type="submit" variant="accent" disabled={busy}>
                    {busy ? "Memproses..." : manualIsUri ? "Decode URI" : "Simpan secret"}
                  </Button>
                </div>
              </form>
            )}
          </div>
        )}
      </ViewShell>
    </div>
  );
}
