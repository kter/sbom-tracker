import { useEffect, useState, type ReactNode, type Ref } from "react";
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

export function SeverityBadge({ severity, cvssScore }: { severity: Severity; cvssScore?: number }) {
  return <span className={`badge severity-${severity.toLowerCase()}`}>{severity}{cvssScore !== undefined && ` ${cvssScore.toFixed(1)}`}</span>;
}

export function FilterSelect<T extends string>({ label, value, options, onChange }: {
  label: string;
  value: T;
  options: readonly (readonly [T, string])[];
  onChange: (value: T) => void;
}) {
  return (
    <label className="filter-label">{label}
      <select value={value} onChange={(event) => {
        const selected = options.find(([key]) => key === event.currentTarget.value);
        if (selected) onChange(selected[0]);
      }}>
        {options.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select>
    </label>
  );
}

export function QuerySearch({ label, value, onChange }: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const [lastValue, setLastValue] = useState(value);
  const [draft, setDraft] = useState(value);
  if (lastValue !== value) {
    setLastValue(value);
    setDraft(value);
  }

  useEffect(() => {
    if (draft === value) return;
    const timer = window.setTimeout(() => onChange(draft), 300);
    return () => window.clearTimeout(timer);
  }, [draft, onChange, value]);

  return <label className="filter-label search-filter">{label}
    <input type="search" value={draft} onChange={(event) => setDraft(event.currentTarget.value)} />
  </label>;
}

export function CopyButton({ value, label }: { value: string; label: string }) {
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
      <button type="button" onClick={() => void copy()}>{label}</button>
      <span className="muted" role="status">
        {status === "copied" ? "Copied" : status === "failed" ? "Select and copy the text manually." : null}
      </span>
    </div>
  );
}

export function DataTable({ label, columns, children, ref }: { label: string; columns: string[]; children: ReactNode; ref?: Ref<HTMLDivElement> }) {
  return (
    <div className="table-scroll" tabIndex={0} role="region" aria-label={label} ref={ref}>
      <table>
        <thead><tr>{columns.map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export function ClickableRow({ children }: { children: ReactNode }) {
  return <tr className="clickable-row" onClick={(event) => {
    if (event.target instanceof Element && event.target.closest("a, button")) return;
    event.currentTarget.querySelector<HTMLElement>("[data-row-action]")?.click();
  }}>{children}</tr>;
}

export function PageControls({ loading, error, nextToken, loadMore, retry }: {
  loading: boolean;
  error?: string;
  nextToken?: string;
  loadMore: () => void;
  retry: () => void;
}) {
  if (!loading && !error && !nextToken) return null;
  return (
    <div className="panel-footer">
      <ErrorMessage message={error} />
      {loading ? <p className="muted" role="status">Loading…</p>
        : error ? <button type="button" onClick={retry}>Retry</button>
        : <button type="button" onClick={loadMore}>Load more</button>}
    </div>
  );
}
