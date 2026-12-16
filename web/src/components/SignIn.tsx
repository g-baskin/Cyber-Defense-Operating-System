import { useId, useState, type FormEvent } from "react";
import type { ApiError } from "../api/client";

export interface SignInProps {
  onSubmit: (token: string) => void;
  busy: boolean;
  error: ApiError | null;
}

export function SignIn({ onSubmit, busy, error }: SignInProps) {
  const [token, setToken] = useState("");
  const inputId = useId();
  const hintId = useId();
  const errorId = useId();

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = token;
    setToken("");
    onSubmit(value);
  }

  return (
    <main id="main" className="signin">
      <h1>Sign in to CDOS</h1>
      <p className="summary">Synthetic evaluation workspace. Use a development token.</p>
      <form onSubmit={handleSubmit} noValidate>
        <label htmlFor={inputId}>Development token</label>
        <p id={hintId} className="hint">
          Held in memory for this tab only. Reloading the page signs you out.
        </p>
        <input
          id={inputId}
          name="token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          required
          value={token}
          onChange={(event) => setToken(event.target.value)}
          aria-describedby={error ? `${hintId} ${errorId}` : hintId}
          aria-invalid={error ? true : undefined}
        />
        <button type="submit" className="button" disabled={busy || token.trim() === ""}>
          {busy ? "Signing in" : "Sign in"}
        </button>
      </form>
      {error && (
        <div id={errorId} role="alert" className="error">
          <p>{error.message}</p>
          <p className="detail">
            Code <code>{error.code}</code>
            {error.requestId && (
              <>
                {" "}
                · request <code>{error.requestId}</code>
              </>
            )}
          </p>
          {error.serverMessage && <p className="detail">Server: {error.serverMessage}</p>}
        </div>
      )}
    </main>
  );
}
