jest.mock("next-auth", () => ({ AuthError: class extends Error {} }));
jest.mock("next-auth/providers/credentials", () => jest.fn());
jest.mock("next-auth/providers/keycloak", () => jest.fn());
jest.mock("next-auth/providers/auth0", () => jest.fn());
jest.mock("next-auth/providers/microsoft-entra-id", () => jest.fn());
jest.mock("next-auth/providers/okta", () => jest.fn());
jest.mock("next-auth/providers/onelogin", () => jest.fn());
jest.mock("@/utils/apiUrl", () => ({ getApiURL: jest.fn() }));
jest.mock("@/shared/lib/oauth2proxy-auth", () => ({ authorizeOAuth2Proxy: jest.fn() }));

const env = process.env;
const issuer = "https://issuer.example.test";
const endpoint = `${issuer}/token`;

function loadOidcConfig(method?: string) {
  jest.resetModules();
  process.env = {
    ...env,
    AUTH_TYPE: "OIDC",
    KEEP_OIDC_ISSUER: issuer,
    KEEP_OIDC_CLIENT_ID: "test-client",
    KEEP_OIDC_CLIENT_SECRET: "fake-test-secret",
    KEEP_OIDC_TOKEN_TYPE: "id_token",
  };
  delete process.env.KEEP_OIDC_TOKEN_ENDPOINT_AUTH_METHOD;
  if (method !== undefined) process.env.KEEP_OIDC_TOKEN_ENDPOINT_AUTH_METHOD = method;
  return (jest.requireActual<typeof import("./auth.config")>("./auth.config")).config;
}

afterEach(() => {
  process.env = env;
  jest.restoreAllMocks();
});

function oidcProvider(config: ReturnType<typeof loadOidcConfig>) {
  return config.providers.find((provider) => "id" in provider && provider.id === "oidc");
}

test("generic OIDC can opt in to POST client authentication for code exchange", () => {
  const config = loadOidcConfig("client_secret_post");
  expect(oidcProvider(config)).toMatchObject({
    checks: ["pkce", "state"],
    client: { token_endpoint_auth_method: "client_secret_post" },
  });
});

test("generic OIDC preserves the Auth.js code exchange default when unset", () => {
  expect(oidcProvider(loadOidcConfig())).not.toHaveProperty("client");
});

test("an expired generic OIDC session refreshes with POST credentials and updates its tokens", async () => {
  const config = loadOidcConfig("client_secret_post");
  const originalFetch = globalThis.fetch;
  const fetch = jest.fn<ReturnType<typeof originalFetch>, Parameters<typeof originalFetch>>()
    .mockResolvedValueOnce({ json: async () => ({ token_endpoint: endpoint }) } as Response)
    .mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        id_token: "new-id-token",
        access_token: "new-access-token",
        refresh_token: "rotated-refresh-token",
        expires_in: 60,
      }),
    } as Response);
  globalThis.fetch = fetch;
  const result = await config.callbacks.jwt({
    token: {
      accessToken: "expired-id-token",
      accessTokenExpires: Date.now() - 1000,
      refreshToken: "old-refresh-token",
    },
    account: null,
    user: {
      id: "test-user-id",
      name: "Test User",
      email: "test@example.test",
      accessToken: "expired-id-token",
    },
  }).finally(() => {
    globalThis.fetch = originalFetch;
  });
  expect(fetch).toHaveBeenNthCalledWith(1, `${issuer}/.well-known/openid-configuration`);
  expect(fetch).toHaveBeenNthCalledWith(2, endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: expect.any(URLSearchParams),
  });
  expect(Object.fromEntries(fetch.mock.calls[1][1]?.body as URLSearchParams)).toEqual({
    client_id: "test-client",
    client_secret: "fake-test-secret",
    grant_type: "refresh_token",
    refresh_token: "old-refresh-token",
  });
  expect(result).toMatchObject({
    accessToken: "new-id-token",
    refreshToken: "rotated-refresh-token",
  });
});
