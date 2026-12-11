import {
  useId,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { closePopover } from "../lib/ipc";

type ButtonVariant = "default" | "accent" | "danger" | "text";

const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  accent:
    "border-transparent bg-accent text-onaccent hover:bg-accentstrong disabled:opacity-50",
  default:
    "border-line bg-field text-fg hover:bg-press disabled:opacity-50",
  danger:
    "border-danger bg-transparent text-danger hover:bg-hover disabled:opacity-50",
  text: "border-transparent bg-transparent text-fg hover:bg-hover disabled:opacity-50",
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
}

export function Button({
  variant = "default",
  className = "",
  ...rest
}: ButtonProps) {
  return (
    <button
      type="button"
      {...rest}
      className={`inline-flex min-h-8 items-center justify-center rounded border px-3.5 py-1 text-sm transition-colors ${BUTTON_VARIANTS[variant]} ${className}`}
    />
  );
}

const FIELD_CLASS =
  "mt-1 w-full rounded border border-fieldline bg-field px-2.5 py-1.5 text-sm text-fg placeholder:text-muted";

export function TextInput({
  className = "",
  ...rest
}: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...rest} className={`${FIELD_CLASS} ${className}`} />;
}

export function TextArea({
  className = "",
  ...rest
}: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...rest} className={`${FIELD_CLASS} ${className}`} />;
}

export function SelectInput({
  className = "",
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...rest} className={`${FIELD_CLASS} ${className}`} />;
}

interface FieldProps {
  label: string;
  htmlFor: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function Field({ label, htmlFor, action, children, className = "" }: FieldProps) {
  return (
    <div className={className}>
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={htmlFor} className="block text-xs text-muted">
          {label}
        </label>
        {action}
      </div>
      {children}
    </div>
  );
}

interface ToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  labelledBy: string;
}

export function Toggle({ checked, onChange, disabled, labelledBy }: ToggleProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-labelledby={labelledBy}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative h-5 w-10 shrink-0 rounded-full border transition-colors disabled:opacity-50 ${
        checked ? "border-accent bg-accent" : "border-muted bg-transparent"
      }`}
    >
      <span
        aria-hidden="true"
        className={`absolute top-1/2 h-3 w-3 -translate-y-1/2 rounded-full transition-all ${
          checked ? "left-[22px] bg-onaccent" : "left-1 bg-muted"
        }`}
      />
    </button>
  );
}

interface ToggleRowProps {
  title: string;
  description?: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}

export function ToggleRow({
  title,
  description,
  checked,
  onChange,
  disabled,
}: ToggleRowProps) {
  const labelId = useId();
  return (
    <div className="flex items-start justify-between gap-4 py-2.5">
      <div className="min-w-0">
        <p id={labelId} className="text-sm text-fg">
          {title}
        </p>
        {description && <p className="mt-0.5 text-xs text-muted">{description}</p>}
      </div>
      <Toggle
        checked={checked}
        onChange={onChange}
        disabled={disabled}
        labelledBy={labelId}
      />
    </div>
  );
}

interface NavRowProps {
  title: string;
  detail?: string;
  onClick: () => void;
}

export function NavRow({ title, detail, onClick }: NavRowProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full items-center justify-between gap-3 rounded px-3 py-2.5 text-left transition-colors hover:bg-hover active:bg-press"
    >
      <span className="min-w-0">
        <span className="block text-sm text-fg">{title}</span>
        {detail && <span className="block truncate text-xs text-muted">{detail}</span>}
      </span>
      <span aria-hidden="true" className="text-muted">
        ›
      </span>
    </button>
  );
}

export function SectionLabel({ children }: { children: ReactNode }) {
  return <h2 className="pb-1 pt-4 text-xs font-semibold text-muted">{children}</h2>;
}

interface NoticeProps {
  kind: "success" | "error" | "info";
  children: ReactNode;
}

export function Notice({ kind, children }: NoticeProps) {
  const tone =
    kind === "error" ? "text-danger" : kind === "success" ? "text-ok" : "text-fg";
  return (
    <p
      role={kind === "error" ? "alert" : "status"}
      className={`my-2 border-y border-line py-2 text-xs ${tone}`}
    >
      {kind === "error" && <span className="font-semibold">Kesalahan: </span>}
      {children}
    </p>
  );
}

interface ViewShellProps {
  title: string;
  onBack: () => void;
  action?: ReactNode;
  children: ReactNode;
}

/** Kerangka halaman turunan: header dengan tombol kembali, isi yang dapat digulir. */
export function ViewShell({ title, onBack, action, children }: ViewShellProps) {
  return (
    <div className="flex h-full flex-col">
      <header className="flex h-12 shrink-0 items-center gap-1.5 border-b border-line px-3">
        <button
          type="button"
          onClick={onBack}
          aria-label="Kembali"
          className="flex h-7 w-7 items-center justify-center rounded-md text-fg transition-colors hover:bg-hover active:bg-press"
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 14 14"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M8.75 2.75L4.5 7l4.25 4.25" />
          </svg>
        </button>
        <h1 className="min-w-0 flex-1 truncate text-sm font-semibold text-fg">{title}</h1>
        {action}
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
      <div className="flex-1 overflow-y-auto px-4 pb-4 pt-1">{children}</div>
    </div>
  );
}
