import { useState } from "react";
import {
  addAccount,
  deleteAccount,
  keys,
  setAccountPassword,
  useAccounts,
  useCanEdit,
  useMe,
} from "../api";
import { Outcome, QueryState, TextField, useRunner } from "./common";

/** Who can log in: apctl's own accounts, kept here, or where they come from instead. */
export function Accounts() {
  const accounts = useAccounts();
  const canEdit = useCanEdit();
  const me = useMe().data?.user ?? null;
  const { busy, msg, run } = useRunner([keys.accounts()]);
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  // The account whose new password is being typed, and the password.
  const [changing, setChanging] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState("");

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
              <table className="table accounts">
                <tbody>
                  {a.users.map((u) => (
                    <tr key={u}>
                      <td>
                        {u}
                        {u === me && <span className="muted"> (you)</span>}
                      </td>
                      <td className="actions-cell">
                        {canEdit && changing === u ? (
                          <form
                            className="inline-form"
                            onSubmit={(e) => {
                              e.preventDefault();
                              void run(async () => {
                                await setAccountPassword(u, newPassword);
                                setChanging(null);
                                setNewPassword("");
                                return u === me
                                  ? "Your password is changed; your other sessions are signed out."
                                  : `${u}'s password is changed, and their sessions are signed out.`;
                              });
                            }}
                          >
                            <TextField
                              type="password"
                              autoComplete="new-password"
                              aria-label={`New password for ${u}`}
                              placeholder="New password (8 or more)"
                              value={newPassword}
                              onChange={setNewPassword}
                            />
                            <button className="btn" type="submit" disabled={busy || newPassword.length < 8}>
                              Save
                            </button>
                            <button className="btn" type="button" onClick={() => setChanging(null)}>
                              Cancel
                            </button>
                          </form>
                        ) : (
                          canEdit && (
                            <>
                              <button
                                className="btn"
                                disabled={busy}
                                onClick={() => {
                                  setChanging(u);
                                  setNewPassword("");
                                }}
                              >
                                Change password
                              </button>
                              <button
                                className="btn"
                                disabled={busy || a.users.length === 1}
                                title={a.users.length === 1 ? "The last account cannot be removed" : undefined}
                                onClick={() => {
                                  const self = u === me ? " This signs you out." : "";
                                  if (!window.confirm(`Remove the account ${u}?${self}`)) return;
                                  void run(async () => {
                                    await deleteAccount(u);
                                    return `Removed ${u}.`;
                                  });
                                }}
                              >
                                Remove
                              </button>
                            </>
                          )
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {canEdit && (
                <form
                  className="inline-form add-account"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void run(async () => {
                      await addAccount(name, password);
                      setName("");
                      setPassword("");
                      return `Added ${name}.`;
                    });
                  }}
                >
                  <TextField
                    aria-label="New account's username"
                    placeholder="Username"
                    autoComplete="off"
                    value={name}
                    onChange={setName}
                  />
                  <TextField
                    type="password"
                    aria-label="New account's password"
                    placeholder="Password (8 or more)"
                    autoComplete="new-password"
                    value={password}
                    onChange={setPassword}
                  />
                  <button className="btn" type="submit" disabled={busy || !name || password.length < 8}>
                    Add account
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
