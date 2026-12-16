import { useEffect, useMemo, useState } from "react";
import { ApiClient, ApiError, TokenStore, type WhoAmI } from "./api/client";
import { Layout } from "./components/Layout";
import { SignIn } from "./components/SignIn";
import { sectionFromHash } from "./routes";

export interface AppProps {
  client?: ApiClient;
  tokens?: TokenStore;
}

export function App({ client: injected, tokens: injectedTokens }: AppProps) {
  const tokens = useMemo(() => injectedTokens ?? new TokenStore(), [injectedTokens]);
  const client = useMemo(() => injected ?? new ApiClient({ tokens }), [injected, tokens]);
  const [principal, setPrincipal] = useState<WhoAmI | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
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
  return (
    <Layout
      current={sectionFromHash(hash)}
      principalLabel={`${principal.actor_id} · tenant ${principal.tenant_id}`}
      onSignOut={signOut}
    />
  );
}
