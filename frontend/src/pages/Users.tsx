import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Users } from "lucide-react";

import { soc, type Organization, type UserSummary } from "../lib/soc";
import {
  Empty,
  ErrorBanner,
  Field,
  KeyValues,
  Modal,
  StatusBadge,
  SuccessBanner,
} from "../components/ui";
import { errorText } from "../lib/format";
import { confirmDialog } from "../components/Dialog";

const ROLE_HELP: Record<string, string> = {
  ORG_ADMIN: "Everything, including users, data sources, policies and settings.",
  ANALYST: "Investigate alerts, manage incidents, request and approve responses.",
  VIEWER: "Read-only access to alerts, events and incidents.",
};


export default function UsersPage({
  isAdmin,
  currentUserId,
}: {
  isAdmin: boolean;
  currentUserId: number;
}) {
  const [organization, setOrganization] = useState<Organization | null>(null);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      setOrganization(await soc.organization());
      if (isAdmin) setUsers(await soc.users());
    } catch (err) {
      setError(errorText(err, "Unable to load users."));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load]);

  async function act(run: () => Promise<unknown>, message: string) {
    setError("");
    setSuccess("");

    try {
      await run();
      setSuccess(message);
      await load();
    } catch (err) {
      setError(errorText(err, "The change could not be saved."));
    }
  }

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      {organization && (
        <section className="panel ev-panel">
          <div className="ui-section-head"><h4>Organization</h4></div>
          <KeyValues
            rows={[
              ["Name", organization.name],
              ["Identifier", organization.slug],
              ["Organization ID", organization.id],
            ]}
          />
        </section>
      )}

      <section className="panel ev-panel">
        <div className="ui-section-head">
          <h4>Team ({users.length})</h4>
          {isAdmin && (
            <div className="ui-inline">
              <button className="secondary-button" onClick={() => void load()} disabled={loading}>
                <RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh
              </button>
              <button className="primary-button" onClick={() => setCreating(true)}>
                <Plus size={15} /> Add user
              </button>
            </div>
          )}
        </div>

        {!isAdmin ? (
          <Empty icon={<Users size={27} />} title="Admins only" text="Only organization admins can manage users." />
        ) : users.length === 0 ? (
          <Empty icon={<Users size={27} />} title={loading ? "Loading..." : "No users"} />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const self = user.id === currentUserId;

                  return (
                    <tr key={user.id} className="ui-no-pointer">
                      <td className="alert-title-cell">
                        <strong>{user.email}{self && " (you)"}</strong>
                        <span>{ROLE_HELP[user.role]}</span>
                      </td>
                      <td>
                        <select
                          className="ui-select"
                          value={user.role}
                          disabled={self}
                          title={self ? "You cannot change your own role" : undefined}
                          onChange={(e) => void act(() => soc.setUserRole(user.id, e.target.value), `${user.email} is now ${e.target.value}.`)}
                        >
                          <option value="ORG_ADMIN">Admin</option>
                          <option value="ANALYST">Analyst</option>
                          <option value="VIEWER">Viewer</option>
                        </select>
                      </td>
                      <td><StatusBadge status={user.is_active ? "ACTIVE" : "INACTIVE"} /></td>
                      <td>
                        {!self && (user.is_active ? (
                          <button
                            className="text-button ds-danger"
                            onClick={async () => {
                              if (
                                await confirmDialog({
                                  title: `Deactivate ${user.email}?`,
                                  message: "They are signed out everywhere and can no longer sign in. Their history stays, and you can reactivate them later.",
                                  confirmLabel: "Deactivate",
                                  danger: true,
                                })
                              ) {
                                void act(() => soc.deactivateUser(user.id), `${user.email} deactivated.`);
                              }
                            }}
                          >
                            Deactivate
                          </button>
                        ) : (
                          <button className="text-button" onClick={() => void act(() => soc.reactivateUser(user.id), `${user.email} reactivated.`)}>
                            Reactivate
                          </button>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {creating && (
        <NewUserModal
          onClose={() => setCreating(false)}
          onInvited={(message, link) => {
            setCreating(false);
            // The link appears only when SEER could not send the email, so
            // an admin can pass it on rather than the invitation being lost.
            setSuccess(link ? `${message}\n\n${link}` : message);
            void load();
          }}
        />
      )}
    </div>
  );
}

function NewUserModal({
  onClose,
  onInvited,
}: {
  onClose: () => void;
  onInvited: (message: string, link?: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("ANALYST");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit() {
    setBusy(true);
    setError("");

    try {
      const result = await soc.inviteUser({ email: email.trim(), role });
      onInvited(result.detail, result.invite_link);
    } catch (err) {
      setError(errorText(err, "The invitation could not be sent."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Invite someone"
      onClose={onClose}
      footer={
        <>
          <button className="secondary-button" onClick={onClose}>Cancel</button>
          <button
            className="primary-button"
            onClick={() => void submit()}
            disabled={busy || !email.includes("@")}
          >
            {busy ? "Sending..." : "Send invitation"}
          </button>
        </>
      }
    >
      <ErrorBanner message={error} />
      <Field
        label="Email"
        hint="They choose their own password from a link, so nobody else ever knows it."
      >
        <input
          className="ui-input"
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="analyst@yourcompany.com"
        />
      </Field>
      <Field label="Role" hint="Promote to Admin afterwards if needed.">
        <select className="ui-select" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="ANALYST">Analyst</option>
          <option value="VIEWER">Viewer</option>
        </select>
      </Field>
      <p className="ui-muted">{ROLE_HELP[role]}</p>
      <p className="ui-muted">
        The link works once and expires in seven days. If this SEER has no mail
        server configured, you will be given the link to pass on yourself.
      </p>
    </Modal>
  );
}
