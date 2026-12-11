import { useEffect, useState } from "react";
import { useRuntimeStore } from "../stores/runtimeStore";
import { useProfilesStore } from "../stores/profilesStore";
import {
  extractErrorMessage,
  runDiagnostics,
  type DiagnosticsReport,
  type LogEntry,
} from "../lib/ipc";
import { Button, Notice, SectionLabel, ViewShell } from "../components/ui";

type LevelFilter = "all" | LogEntry["level"];

const FILTERS: readonly { id: LevelFilter; label: string }[] = [
  { id: "all", label: "Semua" },
  { id: "info", label: "Info" },
  { id: "warn", label: "Warn" },
  { id: "error", label: "Error" },
];

function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString("id-ID", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

const STATUS_TEXT = { pass: "OK", warn: "Peringatan", fail: "Gagal" } as const;
const STATUS_TONE = { pass: "text-ok", warn: "text-warn", fail: "text-danger" } as const;

export function ActivityPage({ onBack }: { onBack: () => void }) {
  const { logs, loadLogs, clearLogs } = useRuntimeStore();
  const selectedId = useProfilesStore((s) => s.selectedId);
  const [filter, setFilter] = useState<LevelFilter>("all");
  const [copied, setCopied] = useState(false);
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagReport, setDiagReport] = useState<DiagnosticsReport | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const filteredLogs = filter === "all" ? logs : logs.filter((entry) => entry.level === filter);

  const handleRunDiagnostics = async () => {
    setDiagRunning(true);
    setDiagError(null);
    try {
      setDiagReport(await runDiagnostics(selectedId ?? undefined));
    } catch (err) {
      setDiagError(extractErrorMessage(err, "Gagal menjalankan diagnostik."));
    } finally {
      setDiagRunning(false);
    }
  };

  const handleCopy = async () => {
    const diagText = diagReport
      ? [
          `=== DIAGNOSTIK HIBUAGATE (${formatTime(diagReport.checkedAt)}) ===`,
          ...diagReport.checks.map(
            (c) =>
              `[${c.status.toUpperCase()}] ${c.name}: ${c.detail}${
                c.latencyMs !== null ? ` (${c.latencyMs} ms)` : ""
              }`
          ),
          "",
        ].join("\n")
      : "";
    const logText = filteredLogs
      .map(
        (item) =>
          `[${formatTime(item.timestamp)}] [${item.level.toUpperCase()}] [${item.source}] ${item.message}`
      )
      .join("\n");

    try {
      await navigator.clipboard.writeText(`${diagText}${logText}`);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <ViewShell
      title="Aktivitas & diagnostik"
      onBack={onBack}
      action={
        <Button
          variant="accent"
          disabled={diagRunning}
          onClick={() => void handleRunDiagnostics()}
          className="mr-1"
        >
          {diagRunning ? "Menguji..." : "Diagnostik"}
        </Button>
      }
    >
      {diagError && <Notice kind="error">{diagError}</Notice>}

      {diagReport && (
        <section aria-label="Hasil diagnostik">
          <SectionLabel>{`Hasil diagnostik · ${formatTime(diagReport.checkedAt)}`}</SectionLabel>
          <ul className="divide-y divide-line border-y border-line">
            {diagReport.checks.map((check) => (
              <li key={check.id} className="py-2.5">
                <div className="flex items-baseline justify-between gap-3">
                  <p className="min-w-0 text-sm">{check.name}</p>
                  <p className={`shrink-0 text-xs font-semibold ${STATUS_TONE[check.status]}`}>
                    {STATUS_TEXT[check.status]}
                    {check.latencyMs !== null ? ` · ${check.latencyMs} ms` : ""}
                  </p>
                </div>
                <p className="font-tabular mt-0.5 break-words text-xs text-muted">
                  {check.detail}
                </p>
              </li>
            ))}
          </ul>
        </section>
      )}

      <SectionLabel>{`Log tersanitasi (${filteredLogs.length})`}</SectionLabel>
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2">
        <div
          role="group"
          aria-label="Filter level log"
          className="inline-flex rounded border border-line p-0.5 text-xs"
        >
          {FILTERS.map((item) => (
            <button
              key={item.id}
              type="button"
              aria-pressed={filter === item.id}
              onClick={() => setFilter(item.id)}
              className={`min-h-7 rounded px-2.5 transition-colors ${
                filter === item.id
                  ? "bg-press font-semibold text-fg"
                  : "text-muted hover:bg-hover hover:text-fg"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        <div className="flex gap-1">
          <Button
            variant="text"
            disabled={filteredLogs.length === 0 && !diagReport}
            onClick={() => void handleCopy()}
            className="min-h-7 px-2 text-xs"
          >
            {copied ? "Tersalin" : "Salin laporan"}
          </Button>
          <Button
            variant="text"
            disabled={logs.length === 0}
            onClick={() => void clearLogs()}
            className="min-h-7 px-2 text-xs"
          >
            Bersihkan
          </Button>
        </div>
      </div>

      {filteredLogs.length === 0 ? (
        <p className="py-3 text-sm text-muted">Belum ada catatan untuk filter ini.</p>
      ) : (
        <ul className="font-tabular divide-y divide-line border-y border-line text-xs">
          {filteredLogs.map((entry, idx) => (
            <li key={`${entry.timestamp}-${idx}`} className="py-2">
              <div className="flex gap-2 text-muted">
                <span>{formatTime(entry.timestamp)}</span>
                <span
                  className={`font-semibold uppercase ${
                    entry.level === "error"
                      ? "text-danger"
                      : entry.level === "warn"
                        ? "text-warn"
                        : ""
                  }`}
                >
                  {entry.level}
                </span>
                <span className="truncate">{entry.source}</span>
              </div>
              <p className="mt-0.5 break-words text-fg">{entry.message}</p>
            </li>
          ))}
        </ul>
      )}
    </ViewShell>
  );
}
