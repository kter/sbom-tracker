import { useState, type FormEvent } from "react";
import type { Api, ApiKey, CreatedApiKey } from "../api";
import { errorMessage, usePage } from "../data";
import { CopyButton, DataTable, DateTime, ErrorMessage, PageControls } from "../ui";

type KeyPreview = Pick<ApiKey, "keyId" | "name" | "prefix">;

export function ApiKeysPage({ api }: { api: Api }) {
  const page = usePage(api.listApiKeys, "keyId");
  const [newKey, setNewKey] = useState<CreatedApiKey>();
  const [recent, setRecent] = useState<KeyPreview[]>([]);
  const [deleted, setDeleted] = useState<string[]>([]);
  const [confirming, setConfirming] = useState<string>();
  const [deleting, setDeleting] = useState(false);
  const [creating, setCreating] = useState(false);
  const [deleteError, setDeleteError] = useState<string>();
  const [createError, setCreateError] = useState<string>();
  const listedIds = new Set(page.items.map(({ keyId }) => keyId));
  const keys: (KeyPreview & { createdAt?: string })[] = [
    ...recent.filter(({ keyId }) => !listedIds.has(keyId)),
    ...page.items,
  ].filter(({ keyId }) => !deleted.includes(keyId));

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const name = String(new FormData(form).get("name") ?? "").trim();
    if (!name) {
      setCreateError("Name is required.");
      return;
    }
    setCreateError(undefined);
    setCreating(true);
    try {
      const result = await api.createApiKey(name);
      setNewKey(result);
      setRecent((previous) => [{ keyId: result.keyId, name: result.name, prefix: result.key.slice(0, 8) }, ...previous]);
      form.reset();
      page.refresh();
    } catch (error) {
      setCreateError(errorMessage(error));
    } finally {
      setCreating(false);
    }
  }

  async function remove(keyId: string) {
    setDeleting(true);
    setDeleteError(undefined);
    try {
      await api.deleteApiKey(keyId);
      setDeleted((previous) => [...previous, keyId]);
      setConfirming(undefined);
      if (newKey?.keyId === keyId) setNewKey(undefined);
    } catch (error) {
      setDeleteError(errorMessage(error));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <>
      <div className="page-heading">
        <h1>API keys</h1>
        <p className="muted">Create credentials for CI to upload SBOMs and read findings.</p>
      </div>
      <div className="split-layout">
        <section className="panel" aria-labelledby="keys-list-title">
          <div className="panel-header">
            <h2 id="keys-list-title">Issued keys</h2>
            <button type="button" disabled={page.loading || creating || deleting} onClick={page.refresh}>Refresh</button>
          </div>
          <DataTable label="Issued API keys" columns={["Name", "Prefix", "Created", "Actions"]}>
            {keys.map((key) => (
              <tr key={key.keyId}>
                <th scope="row">{key.name}</th>
                <td><code>{key.prefix}</code></td>
                <td>{key.createdAt ? <DateTime value={key.createdAt} /> : <span className="muted">Pending sync</span>}</td>
                <td>{confirming === key.keyId ? (
                  <div className="confirm" role="group" aria-label={`Confirm deletion of ${key.name}`}>
                    <p>Delete this key?</p>
                    <div className="button-row">
                      <button className="danger" type="button" disabled={deleting || creating} onClick={() => void remove(key.keyId)}>
                        {deleting ? "Deleting…" : "Delete key"}
                      </button>
                      <button type="button" disabled={deleting} onClick={() => setConfirming(undefined)}>Cancel</button>
                    </div>
                    <ErrorMessage message={deleteError} />
                  </div>
                ) : (
                  <button type="button" disabled={deleting} onClick={() => {
                    setDeleteError(undefined);
                    setConfirming(key.keyId);
                  }}>Delete</button>
                )}</td>
              </tr>
            ))}
            {!keys.length && !page.loading && !page.error && <tr><td colSpan={4} className="empty">No API keys yet.</td></tr>}
          </DataTable>
          <PageControls {...page} disabled={creating || deleting} />
        </section>
        <section className="panel form-panel" aria-labelledby="create-key-title">
          <h2 id="create-key-title">Create API key</h2>
          {newKey ? (
            <div className="key-reveal" key={newKey.keyId}>
              <p className="key-warning" role="status">Copy this key now. It is shown only once.</p>
              <code className="raw-key">{newKey.key}</code>
              <CopyButton value={newKey.key} label="Copy key" />
              <button type="button" onClick={() => setNewKey(undefined)}>Done</button>
            </div>
          ) : (
            <form onSubmit={(event) => void create(event)}>
              <label>Name<input name="name" required disabled={creating} /></label>
              <ErrorMessage message={createError} />
              <button className="primary" type="submit" disabled={creating || deleting || page.loading}>
                {creating ? "Creating…" : "Create key"}
              </button>
            </form>
          )}
        </section>
      </div>
    </>
  );
}
