import { useState } from "react";
import { changePassword, keys, useAccounts, useCanEdit, useMe } from "../api";
import { Outcome, QueryState, TextField, useRunner } from "./common";

/** Who logs in: apctl's one account, whose password changes here given the
 *  current one, or where the accounts come from instead. */
export function Account() {
  const accounts = useAccounts();
  const canEdit = useCanEdit();
  const me = useMe().data?.user ?? null;
  const { busy, msg, run } = useRunner([keys.accounts()]);
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");

  return (
    <div className="panel">
      <QueryState q={accounts}>
        {(a) =>
          !a.managed ? (
            <p className="muted">
              {a.file ? (
                <>
                  The accounts ({a.users.join(", ")}) come from the users file{" "}
                  <code>{a.file}</code>: change them there (lines made with{" "}
                  <code>apctl hash-password</code>) and restart apctl.
                </>
              ) : (
                "apctl runs without login (--no-login): there are no accounts."
              )}
            </p>
          ) : (
            <>
              <p>
                Signed in as <b>{me}</b>.
              </p>
              {canEdit && (
                <form
                  className="inline-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void run(async () => {
                      await changePassword(current, password);
                      setCurrent("");
                      setPassword("");
                      return "Your password is changed; your other sessions are signed out.";
                    });
                  }}
                >
                  {/* For password managers: the account the passwords are for. */}
                  <input type="text" autoComplete="username" value={me ?? ""} readOnly hidden />
                  <TextField
                    type="password"
                    autoComplete="current-password"
                    aria-label="Current password"
                    placeholder="Current password"
                    value={current}
                    onChange={setCurrent}
                  />
                  <TextField
                    type="password"
                    autoComplete="new-password"
                    aria-label="New password"
                    placeholder="New password (8 or more)"
                    value={password}
                    onChange={setPassword}
                  />
                  <button className="btn" type="submit" disabled={busy || !current || password.length < 8}>
                    Change password
                  </button>
                </form>
              )}
              <Outcome msg={msg} />
            </>
          )
        }
      </QueryState>
    </div>
  );
}
