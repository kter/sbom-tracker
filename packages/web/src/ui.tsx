import { useState, type ReactNode } from "react";
import type { Severity } from "./api";

export function ErrorMessage({ message }: { message?: string }) {
  return message ? <p className="error-message" role="alert">{message}</p> : null;
}

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function DateTime({ value }: { value?: string }) {
  if (!value) return <span className="muted">—</span>;
  const date = new Date(value);
  return <time dateTime={value}>{Number.isNaN(date.getTime()) ? value : dateTime.format(date)}</time>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge severity-${severity.toLowerCase()}`}>{severity}</span>;
}

export function CopyButton({ value, label, disabled }: { value: string; label: string; disabled?: boolean }) {
  const [status, setStatus] = useState<"copied" | "failed">();

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setStatus("copied");
    } catch {
      setStatus("failed");
    }
  }

  return (
    <div className="copy-action">
      <button type="button" disabled={disabled} onClick={() => void copy()}>{label}</button>
      <span className="muted" role="status">
        {status === "copied" ? "Copied" : status === "failed" ? "Select and copy the text manually." : null}
      </span>
    </div>
  );
}

export function DataTable({ label, columns, children }: { label: string; columns: string[]; children: ReactNode }) {
  return (
    <div className="table-scroll" tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead><tr>{columns.map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export function PageControls({ loading, error, nextToken, loadMore, retry, disabled }: {
  loading: boolean;
  error?: string;
  nextToken?: string;
  loadMore: () => void;
  retry: () => void;
  disabled?: boolean;
}) {
  if (!loading && !error && !nextToken) return null;
  return (
    <div className="panel-footer">
      <ErrorMessage message={error} />
      {loading ? <p className="muted" role="status">Loading…</p>
        : error ? <button type="button" onClick={retry} disabled={disabled}>Retry</button>
        : <button type="button" onClick={loadMore} disabled={disabled}>Load more</button>}
    </div>
  );
}
