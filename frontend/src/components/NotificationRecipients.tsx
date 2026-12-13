import { useCallback, useEffect, useState } from "react";
import { BellRing, Plus, Send, Trash2 } from "lucide-react";

import {
  soc,
  type NotificationRecipient,
  type NotificationStatus,
} from "../lib/soc";
import { Empty, ErrorBanner, Field, Modal, SuccessBanner } from "./ui";
import { errorText, severityLabel } from "../lib/format";
import { confirmDialog } from "./Dialog";

const BLANK = {
  name: "",
  email: "",
  phone: "",
  minimum_severity: 3,
  on_alert: true,
  on_approval: true,
  enabled: true,
};

/**
 * Who SEER contacts when it finds something.
 *
 * Recipients are not SEER users on purpose: an organization with no
 * security team often needs its IT contractor or a manager reached, and
 * those people never sign in here.
 */
export default function NotificationRecipients({ isAdmin }: { isAdmin: boolean }) {
  const [recipients, setRecipients] = useState<NotificationRecipient[]>([]);
  const [status, setStatus] = useState<NotificationStatus | null>(null);
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState(BLANK);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const load = useCallback(async () => {
    setError("");

    try {
      const [list, channels] = await Promise.all([
        soc.recipients(),
        soc.notificationStatus(),
      ]);
      setRecipients(list);
      setStatus(channels);
    } catch (err) {
      setError(errorText(err, "Could not load the notification settings."));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    setError("");

    try {
      await soc.createRecipient({
        ...draft,
        email: draft.email.trim() || null,
        phone: draft.phone.trim() || null,
      });
      setAdding(false);
      setDraft(BLANK);
      await load();
    } catch (err) {
      setError(errorText(err, "Could not add that recipient."));
    }
  }

  async function test(recipient: NotificationRecipient) {
    setError("");
    setSuccess("");

    try {
      const { results } = await soc.testRecipient(recipient.id);
      const summary = Object.entries(results)
        .map(([channel, outcome]) => `${channel}: ${outcome}`)
        .join(" · ");
      setSuccess(`Test to ${recipient.name} — ${summary}`);
      await load();
    } catch (err) {
      setError(errorText(err, "The test could not be sent."));
    }
  }

  async function remove(recipient: NotificationRecipient) {
    if (
      !(await confirmDialog({
        title: `Stop notifying ${recipient.name}?`,
        message: "They will no longer get alerts or findings from SEER. You can add them again at any time.",
        confirmLabel: "Stop notifying",
        danger: true,
      }))
    ) {
      return;
    }

    try {
      await soc.deleteRecipient(recipient.id);
      await load();
    } catch (err) {
      setError(errorText(err, "Could not remove that recipient."));
    }
  }

  async function toggle(recipient: NotificationRecipient) {
    try {
      await soc.updateRecipient(recipient.id, { enabled: !recipient.enabled });
      await load();
    } catch (err) {
      setError(errorText(err, "Could not change that recipient."));
    }
  }

  return (
    <section className="panel ev-panel">
      <div className="ui-section-head">
        <div>
          <h3>Who SEER tells</h3>
          <p className="ui-muted">
            SEER contacts these people when it finds something worth acting on,
            and when it needs permission to contain an attack. They do not need
            SEER accounts.
          </p>
        </div>
        {isAdmin && (
          <button className="primary-button" onClick={() => setAdding(true)}>
            <Plus size={15} /> Add a recipient
          </button>
        )}
      </div>

      {error && <ErrorBanner message={error} />}
      {success && <SuccessBanner message={success} />}

      {status && (
        <p className="ui-muted">
          Messages go out for {severityLabel(status.minimum_severity)} findings and
          above, at most {status.max_messages_per_hour} per person per hour.{" "}
          {status.email_configured
            ? "Email is set up."
            : "Email is not set up on this server, so email addresses will not receive anything."}{" "}
          {status.sms_configured
            ? `Text messages go through ${status.sms_provider}.`
            : "Text messaging is not set up, so mobile numbers will not receive anything."}
          {!status.public_url_set &&
            " Set SEER_PUBLIC_URL so messages can link back to the alert."}
        </p>
      )}

      {recipients.length === 0 ? (
        <Empty
          icon={<BellRing size={22} />}
          title="Nobody is being told"
          text="SEER is watching, but findings stay in this dashboard until someone is listed here."
        />
      ) : (
        <div className="table-scroll">
          <table className="alert-table ev-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Mobile</th>
                <th>From</th>
                <th>Sends</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {recipients.map((recipient) => (
                <tr key={recipient.id} className={recipient.enabled ? "" : "ui-muted"}>
                  <td>{recipient.name}</td>
                  <td>{recipient.email ?? "—"}</td>
                  <td>{recipient.phone ?? "—"}</td>
                  <td>{severityLabel(recipient.minimum_severity)} and above</td>
                  <td>
                    {[
                      recipient.on_alert ? "findings" : "",
                      recipient.on_approval ? "approval requests" : "",
                    ]
                      .filter(Boolean)
                      .join(", ") || "nothing"}
                  </td>
                  <td>
                    {isAdmin && (
                      <div className="ui-inline">
                        <button
                          className="secondary-button"
                          onClick={() => void test(recipient)}
                        >
                          <Send size={14} /> Test
                        </button>
                        <button
                          className="secondary-button"
                          onClick={() => void toggle(recipient)}
                        >
                          {recipient.enabled ? "Pause" : "Resume"}
                        </button>
                        <button
                          className="icon-button"
                          title="Remove"
                          onClick={() => void remove(recipient)}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {adding && (
        <Modal
          title="Add a recipient"
          onClose={() => setAdding(false)}
          footer={
            <>
              <button className="secondary-button" onClick={() => setAdding(false)}>
                Cancel
              </button>
              <button
                className="primary-button"
                disabled={!draft.name || (!draft.email.trim() && !draft.phone.trim())}
                onClick={() => void save()}
              >
                Add
              </button>
            </>
          }
        >
          <Field label="Name">
            <input
              className="ui-input"
              value={draft.name}
              placeholder="Ada (IT contractor)"
              onChange={(event) => setDraft({ ...draft, name: event.target.value })}
            />
          </Field>

          <Field label="Email address">
            <input
              className="ui-input"
              value={draft.email}
              placeholder="ada@example.com"
              onChange={(event) => setDraft({ ...draft, email: event.target.value })}
            />
          </Field>

          <Field
            label="Mobile number"
            hint="International format, starting with + and the country code."
          >
            <input
              className="ui-input"
              value={draft.phone}
              placeholder="+2348012345678"
              onChange={(event) => setDraft({ ...draft, phone: event.target.value })}
            />
          </Field>

          <Field
            label="Tell them about"
            hint="Lower than Medium is constant background noise on any server."
          >
            <select
              className="ui-select"
              value={draft.minimum_severity}
              onChange={(event) =>
                setDraft({ ...draft, minimum_severity: Number(event.target.value) })
              }
            >
              {[3, 4, 5].map((value) => (
                <option key={value} value={value}>
                  {severityLabel(value)} and above
                </option>
              ))}
            </select>
          </Field>

          <label className="ui-check">
            <input
              type="checkbox"
              checked={draft.on_alert}
              onChange={(event) => setDraft({ ...draft, on_alert: event.target.checked })}
            />
            New findings
          </label>

          <label className="ui-check">
            <input
              type="checkbox"
              checked={draft.on_approval}
              onChange={(event) =>
                setDraft({ ...draft, on_approval: event.target.checked })
              }
            />
            Requests to approve a containment
          </label>
        </Modal>
      )}
    </section>
  );
}
