import { useState } from "react";

import ThemeToggle from "./ThemeToggle";
import { soc } from "../lib/soc";
import { errorText } from "../lib/format";
import SeerLogo from "./SeerLogo";

/**
 * The screen an invitation or reset link opens.
 *
 * Shown before anyone is signed in, because the person using it either
 * has no password yet or cannot remember theirs. The token in the URL is
 * the proof, and it works once.
 */
export default function SetPassword({
  mode,
  token,
  onDone,
}: {
  mode: "invite" | "reset";
  token: string;
  onDone: () => void;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");

  const joining = mode === "invite";

  async function submit() {
    setBusy(true);
    setError("");

    try {
      const result = joining
        ? await soc.acceptInvite(token, password)
        : await soc.resetPassword(token, password);
      setDone(result.detail);
    } catch (err) {
      setError(errorText(err, "That link could not be used."));
    } finally {
      setBusy(false);
    }
  }

  const tooShort = password.length > 0 && password.length < 12;
  const mismatch = confirm.length > 0 && confirm !== password;
  const ready = password.length >= 12 && confirm === password;

  return (
    <div className="login-screen">
      <div className="auth-theme-toggle">
        <ThemeToggle />
      </div>

      <div className="login-panel">
        <div className="login-brand">
          <div className="brand-symbol">
            <SeerLogo size={32} />
          </div>
          <div>
            <h1>SEER</h1>
            <span>SECURITY OPERATIONS</span>
          </div>
        </div>

        {done ? (
          <>
            <div className="login-heading">
              <h2>All set</h2>
              <p>{done}</p>
            </div>
            <button className="primary-button login-button" onClick={onDone}>
              Go to sign in
            </button>
          </>
        ) : (
          <>
            <div className="login-heading">
              <h2>{joining ? "Choose your password" : "Set a new password"}</h2>
              <p>
                {joining
                  ? "You have been given access to SEER. Pick a password only you know."
                  : "Choose a new password. Any other sessions will be signed out."}
              </p>
            </div>

            {error && <div className="error-message">{error}</div>}

            <label htmlFor="new-password">New password</label>
            <input
              id="new-password"
              type="password"
              value={password}
              autoComplete="new-password"
              placeholder="At least 12 characters"
              onChange={(event) => setPassword(event.target.value)}
            />

            <label htmlFor="confirm-password">Confirm password</label>
            <input
              id="confirm-password"
              type="password"
              value={confirm}
              autoComplete="new-password"
              placeholder="Type it again"
              onChange={(event) => setConfirm(event.target.value)}
            />

            {/* Said before submitting rather than after, so nobody has to
                guess what the server wants. */}
            {tooShort && <p className="ui-muted">Use at least 12 characters.</p>}
            {mismatch && <p className="ui-muted">The two passwords do not match.</p>}

            <button
              className="primary-button login-button"
              disabled={busy || !ready}
              onClick={() => void submit()}
            >
              {busy ? "Saving…" : joining ? "Set password and join" : "Change password"}
            </button>
          </>
        )}
      </div>
    </div>
  );
}
