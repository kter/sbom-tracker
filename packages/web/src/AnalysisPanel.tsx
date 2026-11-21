import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ANALYSIS_JUSTIFICATIONS, ANALYSIS_RESPONSES, type Analysis } from "../../core/src/analysis";
import { changedAnalysis, enumLabel } from "./analysis";
import { ApiError, type Api, type Finding } from "./api";
import { errorMessage, useResource } from "./data";
import { analysisStateOptions } from "./finding-filters";
import { Link, vulnerabilityHref } from "./router";
import { DateTime, ErrorMessage, FilterSelect, SeverityBadge } from "./ui";

const justifications = ANALYSIS_JUSTIFICATIONS.map((value) => [value, enumLabel(value)] as const);
const responses = ANALYSIS_RESPONSES.map((value) => [value, enumLabel(value)] as const);

export function AnalysisPanel({ api, finding: selected, onSaved, onDismiss }: {
  api: Api;
  finding: Finding;
  onSaved: (updated: Finding, previous: Finding) => void;
  onDismiss: () => void;
}) {
  const { projectId, findingId } = selected;
  const dialog = useRef<HTMLDialogElement>(null);
  const load = useCallback((signal: AbortSignal) => api.getAnalysis(projectId, findingId, signal), [api, projectId, findingId]);
  const { data, setData, loading, error, refresh } = useResource(load);
  const [draft, setDraft] = useState<Analysis>();
  const [comment, setComment] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string>();
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    const panel = dialog.current!;
    panel.showModal();
    return () => panel.close();
  }, []);

  const finding = data?.finding ?? selected;
  const analysis = draft ?? finding.analysis;
  const update = changedAnalysis(finding.analysis, analysis, comment);
  const hasChanges = Object.keys(update).length > 0;

  function edit(changes: Partial<Analysis>) {
    setDraft({ ...analysis, ...changes });
    setSaved(false);
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data || saving || !hasChanges) return;
    setSaving(true);
    setSaved(false);
    setSaveError(undefined);
    try {
      const result = await api.putAnalysis(projectId, findingId, update);
      setData(result);
      setDraft(undefined);
      setComment("");
      onSaved(result.finding, finding);
      setSaved(true);
    } catch (failure) {
      setSaveError(errorMessage(failure));
      // Someone else changed the analysis: show the current values, keep the user's draft.
      if (failure instanceof ApiError && failure.status === 409) refresh();
    } finally {
      setSaving(false);
    }
  }

  return (
    <dialog className="panel analysis-panel" ref={dialog} aria-labelledby="analysis-title" onCancel={(event) => {
      event.preventDefault();
      if (!saving) onDismiss();
    }} onClose={() => {
      // The browser can close a modal dialog on its own (e.g. a repeated Escape).
      // Keep it open while saving; otherwise treat it as a dismissal.
      if (saving) dialog.current?.showModal();
      else onDismiss();
    }}>
      <div className="panel-header">
        <h2 id="analysis-title">Finding analysis</h2>
        <button type="button" autoFocus disabled={saving} onClick={onDismiss}>Close</button>
      </div>
      <div className="analysis-body">
        <div className="heading-line">
          <Link href={vulnerabilityHref(finding.vulnId)}>{finding.vulnId}</Link>
          <SeverityBadge severity={finding.severity} cvssScore={finding.cvssScore} />
          <span className={`badge state-${finding.state}`}>{enumLabel(finding.state)}</span>
          {finding.fixedVersion && <span>Fixed in {finding.fixedVersion}</span>}
        </div>
        {!!finding.aliases?.length && <p className="muted finding-aliases">Aliases: {finding.aliases.join(", ")}</p>}
        <code className="purl">{finding.purl}</code>
        {loading && <p className="muted" role="status">Loading analysis…</p>}
        <ErrorMessage message={error} />
        {error && <button type="button" onClick={refresh}>Retry</button>}
        {data && <>
          <form className="analysis-form" onSubmit={(event) => void save(event)}>
            <fieldset disabled={saving}>
              <div className="analysis-selects">
                <FilterSelect label="Analysis state" value={analysis.state} options={analysisStateOptions}
                  onChange={(state) => edit({ state })} />
                <FilterSelect label="Justification" value={analysis.justification} options={justifications}
                  onChange={(justification) => edit({ justification })} />
                <FilterSelect label="Vendor response" value={analysis.response} options={responses}
                  onChange={(response) => edit({ response })} />
              </div>
              <label>Details<textarea value={analysis.details ?? ""} rows={3} maxLength={4000}
                onChange={(event) => edit({ details: event.currentTarget.value })} /></label>
              <label className="checkbox-label"><input type="checkbox" checked={analysis.suppressed}
                onChange={(event) => edit({ suppressed: event.currentTarget.checked })} /> Suppressed</label>
              <label>Comment<textarea value={comment} rows={3} maxLength={4000} onChange={(event) => {
                setComment(event.currentTarget.value);
                setSaved(false);
              }} /></label>
            </fieldset>
            <ErrorMessage message={saveError} />
            <div className="button-row">
              <button type="submit" className="primary" disabled={saving || !hasChanges}>{saving ? "Saving…" : "Save"}</button>
              {saved && <span role="status" className="muted">Analysis saved</span>}
            </div>
          </form>
          <section className="analysis-trail">
            <h2>Audit trail</h2>
            {data.trail.length ? <ol className="plain-list">
              {data.trail.map(({ timestamp, commenter, comment: entry }, index) => (
                <li key={`${timestamp}-${index}`}>
                  <div className="trail-entry"><span className="muted"><DateTime value={timestamp} /></span><strong>{commenter}</strong></div>
                  <p>{entry}</p>
                </li>
              ))}
            </ol> : <p className="muted">No audit entries.</p>}
          </section>
        </>}
      </div>
    </dialog>
  );
}
