import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { User, UserManager } from "oidc-client-ts";
import { createApiClient } from "./api";
import { activeAccessToken, logoutUrl } from "./auth";
import type { Config } from "./config";
import { ApiKeysPage } from "./pages/ApiKeysPage";
import { ProjectPage } from "./pages/ProjectPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import { VulnerabilityPage } from "./pages/VulnerabilityPage";
import { Link, matchPath, useRoute } from "./router";
import { ErrorMessage } from "./ui";

function Brand() {
  return <><span className="brand-mark" aria-hidden="true"><span /><span /><span /></span><span>SBOM Tracker</span></>;
}

export function StartScreen({ title, loading, error, reload }: {
  title: string;
  loading?: string;
  error?: string;
  reload?: boolean;
}) {
  return (
    <main className="start">
      <div className="start-card panel">
        <div className="brand"><Brand /></div>
        <h1>{title}</h1>
        {loading && <p className="muted" role="status">{loading}</p>}
        <ErrorMessage message={error} />
        {reload && <button type="button" onClick={() => window.location.reload()}>Reload</button>}
      </div>
    </main>
  );
}

function SignIn({ manager, path, message, clearing }: {
  manager: UserManager;
  path: string;
  message?: string;
  clearing: boolean;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();

  async function signIn() {
    setPending(true);
    setError(undefined);
    try {
      await manager.signinRedirect({ state: path });
    } catch {
      setError("Could not connect to Cognito. Check your connection and try again.");
      setPending(false);
    }
  }

  return (
    <main className="start">
      <div className="start-card panel">
        <div className="brand"><Brand /></div>
        <h1>Sign in</h1>
        <p className="muted">Use your Cognito account to access projects and findings.</p>
        <ErrorMessage message={error ?? message} />
        <button className="primary" type="button" disabled={pending || clearing} onClick={() => void signIn()}>
          {pending ? "Redirecting…" : "Sign in with Cognito"}
        </button>
      </div>
    </main>
  );
}

export function App({ config, manager, initialUser, initialMessage }: {
  config: Config;
  manager: UserManager;
  initialUser: User | null;
  initialMessage?: string;
}) {
  const path = useRoute();
  const [user, setUser] = useState(initialUser);
  const [message, setMessage] = useState(initialMessage);
  const [clearing, setClearing] = useState(false);
  const removing = useRef(false);

  const expire = useCallback((reason = "Your session has expired. Sign in again.") => {
    if (removing.current) return;
    removing.current = true;
    setUser(null);
    setMessage(reason);
    setClearing(true);
    void manager.removeUser().catch(() => {
      setMessage("The expired session could not be cleared. Sign in again.");
    }).finally(() => setClearing(false));
  }, [manager]);

  useEffect(() => {
    if (!user) return;
    const unsubscribe = manager.events.addAccessTokenExpired(() => expire());
    if (!activeAccessToken(user)) expire();
    return unsubscribe;
  }, [expire, manager, user]);

  const api = useMemo(() => createApiClient(config.apiUrl, () => (
    removing.current ? undefined : activeAccessToken(user)
  ), expire), [config.apiUrl, expire, user]);

  async function signOut() {
    if (removing.current) return;
    removing.current = true;
    setClearing(true);
    try {
      await manager.removeUser();
      setUser(null);
      setClearing(false);
      window.location.assign(logoutUrl(config.cognitoDomain, config.userPoolClientId, window.location.origin));
    } catch {
      removing.current = false;
      setClearing(false);
      setMessage("Could not sign out. Please try again.");
    }
  }

  if (!user) return <SignIn manager={manager} path={path} message={message} clearing={clearing} />;

  const projects = matchPath("/", path);
  const projectId = matchPath("/projects/:projectId", path)?.projectId;
  const vulnId = matchPath("/vulns/:vulnId", path)?.vulnId;
  const apiKeys = matchPath("/api-keys", path);

  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <Link className="brand" href="/"><Brand /></Link>
          <nav aria-label="Main navigation">
            <Link href="/" className={projects || projectId || vulnId ? "nav-active" : undefined} aria-current={projects ? "page" : undefined}>Projects</Link>
            <Link href="/api-keys" className={apiKeys ? "nav-active" : undefined} aria-current={apiKeys ? "page" : undefined}>API keys</Link>
          </nav>
          <div className="account">
            <span className="account-email" title={user.profile.email}>{user.profile.email ?? "Signed in"}</span>
            <button type="button" disabled={clearing} onClick={() => void signOut()}>{clearing ? "Signing out…" : "Sign out"}</button>
          </div>
        </div>
      </header>
      <main className="workspace" id="main-content">
        <ErrorMessage message={message} />
        {projects ? <ProjectsPage api={api} />
          : projectId ? <ProjectPage key={projectId} api={api} projectId={projectId} apiUrl={config.apiUrl} />
          : vulnId ? <VulnerabilityPage key={vulnId} api={api} vulnId={vulnId} />
          : apiKeys ? <ApiKeysPage api={api} />
          : <><h1>Page not found</h1><Link href="/">Back to projects</Link></>}
      </main>
    </>
  );
}
