import { useState, type FormEvent } from "react";
import type { Api, Project } from "../api";
import { errorMessage, usePage } from "../data";
import { Link, projectHref } from "../router";
import { DataTable, DateTime, ErrorMessage, PageControls } from "../ui";

export function ProjectsPage({ api }: { api: Api }) {
  const page = usePage(api.listProjects, "id");
  const [created, setCreated] = useState<Project[]>([]);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string>();
  const listedIds = new Set(page.items.map(({ id }) => id));
  const projects = [...created.filter(({ id }) => !listedIds.has(id)), ...page.items];

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    const name = String(fields.get("name") ?? "").trim();
    const version = String(fields.get("version") ?? "").trim();
    if (!name) {
      setCreateError("Name is required.");
      return;
    }
    setCreateError(undefined);
    setCreating(true);
    try {
      const project = await api.createProject({ name, version: version || undefined });
      setCreated((previous) => [project, ...previous]);
      form.reset();
    } catch (error) {
      setCreateError(errorMessage(error));
    } finally {
      setCreating(false);
    }
  }

  return (
    <>
      <div className="page-heading">
        <h1>Projects</h1>
        <p className="muted">Track SBOMs, dependencies, and open vulnerabilities by project.</p>
      </div>
      <div className="split-layout">
        <section className="panel" aria-labelledby="project-list-title">
          <div className="panel-header"><h2 id="project-list-title">Project inventory</h2></div>
          <DataTable label="Projects" columns={["Name", "Version", "Last SBOM", "Components", "Open findings"]}>
            {projects.map((project) => (
              <tr key={project.id}>
                <th scope="row"><Link href={projectHref(project.id)}>{project.name}</Link></th>
                <td>{project.version || "—"}</td>
                <td><DateTime value={project.lastBomAt} /></td>
                <td className="numeric">{project.componentCount}</td>
                <td className="numeric">{project.openFindingCount}</td>
              </tr>
            ))}
            {!projects.length && !page.loading && !page.error && <tr><td colSpan={5} className="empty">No projects yet.</td></tr>}
          </DataTable>
          <PageControls {...page} />
        </section>
        <section className="panel form-panel" aria-labelledby="create-project-title">
          <h2 id="create-project-title">Create project</h2>
          <form onSubmit={(event) => void create(event)}>
            <label>Name<input name="name" required disabled={creating} /></label>
            <label>Version <span className="muted">(optional)</span><input name="version" disabled={creating} /></label>
            <ErrorMessage message={createError} />
            <button className="primary" type="submit" disabled={creating}>{creating ? "Creating…" : "Create project"}</button>
          </form>
        </section>
      </div>
    </>
  );
}
