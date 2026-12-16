import { useEffect, useMemo, useState } from "react";
import { ApiClient, ApiError, TokenStore, type WhoAmI } from "./api/client";
import { ClientContext } from "./components/common";
import { Layout } from "./components/Layout";
import { SignIn } from "./components/SignIn";
import { parseRoute } from "./routes";
import { Screen } from "./screens";

export interface AppProps {
  client?: ApiClient;
  tokens?: TokenStore;
  /** Test seam for the built-in client. */
  fetchImpl?: typeof fetch;
}

export function App({ client: injected, tokens: injectedTokens, fetchImpl }: AppProps) {
  const tokens = useMemo(() => injectedTokens ?? new TokenStore(), [injectedTokens]);
  const [principal, setPrincipal] = useState<WhoAmI | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const client = useMemo(
    () =>
      injected ??
      new ApiClient({
        tokens,
        ...(fetchImpl ? { fetchImpl } : {}),
        onUnauthenticated: (expired) => {
          setPrincipal(null);
          setError(expired);
        },
      }),
    [injected, tokens, fetchImpl],
  );
  const [busy, setBusy] = useState(false);
  const [hash, setHash] = useState(() => window.location.hash);

  useEffect(() => {
    const onHashChange = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  async function signIn(token: string) {
    setBusy(true);
    setError(null);
    try {
      tokens.set(token);
      setPrincipal(await client.whoami());
    } catch (caught) {
      tokens.clear();
      setError(caught instanceof ApiError ? caught : new ApiError("unknown_error", null));
    } finally {
      setBusy(false);
    }
  }

  function signOut() {
    tokens.clear();
    setPrincipal(null);
  }

  if (principal === null) {
    return <SignIn onSubmit={(token) => void signIn(token)} busy={busy} error={error} />;
  }
  const route = parseRoute(hash);
  return (
    <ClientContext.Provider value={client}>
      <Layout
        current={route.section}
        principalLabel={`${principal.actor_id} · tenant ${principal.tenant_id} · ${principal.roles.join(", ")}`}
        onSignOut={signOut}
      >
        <Screen key={`${route.section.id}:${route.id ?? ""}`} route={route} />
      </Layout>
    </ClientContext.Provider>
  );
}
