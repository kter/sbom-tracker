import { UserManager, WebStorageStateStore, type User } from "oidc-client-ts";
import type { Config } from "./config";

export const callbackPath = "/auth/callback/";

export function createUserManager(config: Config) {
  const origin = window.location.origin;
  const store = window.sessionStorage;
  return new UserManager({
    authority: `https://cognito-idp.${config.region}.amazonaws.com/${config.userPoolId}`,
    client_id: config.userPoolClientId,
    redirect_uri: `${origin}${callbackPath}`,
    post_logout_redirect_uri: `${origin}/`,
    response_type: "code",
    scope: "openid email profile",
    userStore: new WebStorageStateStore({ store }),
    stateStore: new WebStorageStateStore({ store, prefix: "sbom-tracker.oidc-state." }),
    automaticSilentRenew: false,
  });
}

export function activeAccessToken(user: User | null) {
  return user && !user.expired ? user.access_token || undefined : undefined;
}

export function restorePath(state: unknown, origin: string): string {
  if (typeof state !== "string" || !state.startsWith("/") || state.startsWith("//") || state.includes("\\")) {
    return "/";
  }
  try {
    const url = new URL(state, origin);
    if (url.origin === origin && !url.pathname.startsWith("//") &&
        url.pathname !== callbackPath && url.pathname !== "/auth/callback") {
      return url.pathname + url.search + url.hash;
    }
  } catch {
    return "/";
  }
  return "/";
}

export function logoutUrl(cognitoDomain: string, clientId: string, origin: string): string {
  return `${cognitoDomain.replace(/\/+$/, "")}/logout?client_id=${encodeURIComponent(clientId)}` +
    `&logout_uri=${encodeURIComponent(`${origin}/`)}`;
}
