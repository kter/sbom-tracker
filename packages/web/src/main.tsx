import { createRoot } from "react-dom/client";
import type { User } from "oidc-client-ts";
import { App, StartScreen } from "./App";
import { activeAccessToken, callbackPath, createUserManager, restorePath } from "./auth";
import { loadConfig, type Config } from "./config";
import { navigate } from "./router";
import "./styles.css";

const root = createRoot(document.getElementById("root")!);
root.render(<StartScreen title="Starting SBOM Tracker" loading="Loading configuration…" />);

async function start() {
  let config: Config;
  try {
    config = await loadConfig();
  } catch (error) {
    root.render(<StartScreen title="Configuration unavailable" error={
      error instanceof Error ? error.message : "Could not read /config.json."
    } reload />);
    return;
  }

  let manager: ReturnType<typeof createUserManager>;
  try {
    manager = createUserManager(config);
  } catch {
    root.render(<StartScreen title="Sign-in unavailable" error="Allow session storage for this site and reload." reload />);
    return;
  }

  const isCallback = window.location.pathname === callbackPath;
  let user: User | null = null;
  let authMessage: string | undefined;
  try {
    if (isCallback) {
      root.render(<StartScreen title="Signing in" loading="Completing Cognito sign-in…" />);
      user = await manager.signinRedirectCallback();
      navigate(restorePath(user.state, window.location.origin), { replace: true });
    } else {
      user = await manager.getUser();
    }
    if (user && !activeAccessToken(user)) {
      user = null;
      await manager.removeUser();
      authMessage = "Your session has expired. Sign in again.";
    }
  } catch {
    user = null;
    authMessage = isCallback ? "Sign-in could not be completed. Please try again." : "The saved session could not be loaded. Sign in again.";
    if (isCallback) navigate("/", { replace: true });
    await manager.removeUser().catch(() => undefined);
  }
  root.render(<App config={config} manager={manager} initialUser={user} initialMessage={authMessage} />);
}

void start();
