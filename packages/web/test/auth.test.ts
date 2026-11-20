import { afterEach, describe, expect, it, vi } from "vitest";
import { InMemoryWebStorage, User } from "oidc-client-ts";
import { activeIdToken, createUserManager, logoutUrl, restorePath } from "../src/auth";

const origin = "http://localhost:5173";

afterEach(() => vi.unstubAllGlobals());

describe("createUserManager", () => {
  it("configures the Cognito code flow and stores authentication data in session storage", async () => {
    const sessionStorage = new InMemoryWebStorage();
    vi.stubGlobal("window", { location: { origin }, sessionStorage });
    const manager = createUserManager({
      apiUrl: "https://api.example.test",
      region: "ap-northeast-1",
      userPoolId: "ap-northeast-1_Example123",
      userPoolClientId: "client123",
      cognitoDomain: "https://tracker.auth.ap-northeast-1.amazoncognito.com",
      sbomBucket: "example-sboms",
    });
    const settings = manager.settings;
    expect(settings).toMatchObject({
      authority: "https://cognito-idp.ap-northeast-1.amazonaws.com/ap-northeast-1_Example123",
      client_id: "client123",
      redirect_uri: `${origin}/auth/callback/`,
      post_logout_redirect_uri: `${origin}/`,
      response_type: "code",
      scope: "openid email profile",
      automaticSilentRenew: false,
      disablePKCE: false,
    });

    await settings.userStore.set("user", "session fixture");
    await settings.stateStore.set("interaction", "state fixture");
    expect(sessionStorage.length).toBe(2);
    expect(await settings.userStore.getAllKeys()).toEqual(["user"]);
    expect(await settings.stateStore.getAllKeys()).toEqual(["interaction"]);
  });
});

describe("logoutUrl", () => {
  it("uses Cognito's logout parameters and encodes the SPA root", () => {
    const domain = "https://tracker.auth.ap-northeast-1.amazoncognito.com";
    expect(logoutUrl(`${domain}/`, "client+id", origin))
      .toBe(`${domain}/logout?client_id=client%2Bid&logout_uri=http%3A%2F%2Flocalhost%3A5173%2F`);
  });
});

describe("restorePath", () => {
  it("restores the requested local path, query and hash", () => {
    expect(restorePath("/projects/a%2Fb?state=open#findings", origin)).toBe("/projects/a%2Fb?state=open#findings");
  });

  it.each([undefined, { path: "/audit" }, "https://elsewhere.test", "//elsewhere.test", "/\\elsewhere.test", "/%2e//elsewhere.test", "/\t/[::", "/auth/callback/?code=old"])
    ("falls back to the root for unusable state %j", (state) => {
      expect(restorePath(state, origin)).toBe("/");
    });
});

describe("activeIdToken", () => {
  const now = 1_790_000_000_000;
  const issuedAt = now / 1000;
  const user = new User({
    access_token: "sample-access",
    id_token: "sample-id",
    token_type: "Bearer",
    profile: { sub: "user", iss: "https://issuer.example.test", aud: "client", exp: issuedAt + 60, iat: issuedAt },
    expires_at: issuedAt + 120,
  });

  it("selects the ID token using its own expiration", () => {
    expect(activeIdToken(user, now)).toBe("sample-id");
    expect(activeIdToken(new User({ ...user, expires_at: issuedAt - 1 }), now)).toBe("sample-id");
    expect(activeIdToken(user, now + 60_000)).toBeUndefined();
  });

  it("rejects missing ID tokens even when the access token is present", () => {
    expect(activeIdToken(new User({ ...user, id_token: undefined }), now)).toBeUndefined();
    expect(activeIdToken(new User({ ...user, id_token: "" }), now)).toBeUndefined();
    expect(activeIdToken(null, now)).toBeUndefined();
  });
});
