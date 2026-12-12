import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Workflow } from "lucide-react";

import { soc, type ResponseAction } from "../lib/soc";
import {
  Drawer,
  Empty,
  ErrorBanner,
  Field,
  KeyValues,
  Section,
  StatusBadge,
  SuccessBanner,
} from "../components/ui";
import { errorText, formatTime, readable, timeAgo } from "../lib/format";

// Agent actions SEER can reverse: lift a block or lock, restore a
// quarantined file or removed autorun, release an isolated machine. An
// ended program has no undo.
const UNDOABLE = [
  "agent_block_ip",
  "agent_lock_account",
  "agent_quarantine_file",
  "agent_remove_persistence",
  "agent_isolate_host",
];

const TABS = [
  { label: "Waiting for approval", status: "PENDING_APPROVAL" },
  { label: "Approved", status: "APPROVED" },
  { label: "Succeeded", status: "SUCCEEDED" },
  { label: "Failed", status: "FAILED" },
  { label: "Rejected", status: "REJECTED" },
  { label: "Cancelled", status: "CANCELLED" },
  { label: "All", status: "" },
];

function target(response: ResponseAction) {
  const parameters = response.parameters ?? {};
  const parts: string[] = [];

  if (typeof parameters.ip === "string") parts.push(parameters.ip);
  if (Array.isArray(parameters.agent_ids)) parts.push(`agents ${parameters.agent_ids.join(", ")}`);

  return parts.join(" · ") || "—";
}

export default function ResponseManagementPage({
  canWrite,
  currentUserId,
  onPendingCount,
}: {
  canWrite: boolean;
  currentUserId: number;
  onPendingCount: (count: number) => void;
}) {
  const [tab, setTab] = useState("PENDING_APPROVAL");
  const [rows, setRows] = useState<ResponseAction[]>([]);
  const [selected, setSelected] = useState<ResponseAction | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [list, pending] = await Promise.all([
        soc.responses({ status: tab || undefined }),
        soc.responses({ status: "PENDING_APPROVAL" }),
      ]);
      setRows(list);
      onPendingCount(pending.length);
    } catch (err) {
      setError(errorText(err, "Unable to load responses."));
    } finally {
      setLoading(false);
    }
  }, [tab, onPendingCount]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />

      <section className="panel ev-panel">
        <div className="ui-tabs">
          {TABS.map((item) => (
            <button
              key={item.label}
              className={tab === item.status ? "ui-tab-active" : ""}
              onClick={() => setTab(item.status)}
            >
              {item.label}
            </button>
          ))}
          <button className="secondary-button ui-push-right" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh
          </button>
        </div>

        {tab === "PENDING_APPROVAL" && rows.length > 0 && (
          <p className="ui-muted ui-gap">
            These actions change systems (for example blocking an IP), so a second person approves
            them. Approving runs the action immediately.
          </p>
        )}

        {rows.length === 0 ? (
          <Empty
            icon={<Workflow size={27} />}
            title={loading ? "Loading..." : "Nothing here"}
            text={tab === "PENDING_APPROVAL" ? "No responses are waiting for approval." : "No responses with this status."}
          />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>Response</th>
                  <th>Target</th>
                  <th>Alert</th>
                  <th>Requested by</th>
                  <th>Status</th>
                  <th>Requested</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id} className={selected?.id === row.id ? "ev-row-selected" : ""} onClick={() => setSelected(row)}>
                    <td className="alert-title-cell">
                      <strong>{readable(row.action_name)}</strong>
                      <span>#{row.id}{row.incident_id ? ` · incident #${row.incident_id}` : ""}</span>
                    </td>
                    <td className="ev-network">{target(row)}</td>
                    <td>#{row.alert_id}</td>
                    <td>{row.source === "AUTOMATED" ? "SEER (policy)" : row.requested_by === currentUserId ? "You" : `Analyst #${row.requested_by}`}</td>
                    <td><StatusBadge status={row.status} /></td>
                    <td className="date-cell">{timeAgo(row.requested_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selected && (
        <ResponseDrawer
          response={selected}
          canWrite={canWrite}
          currentUserId={currentUserId}
          onClose={() => setSelected(null)}
          onChanged={(updated) => {
            setSelected(updated);
            void load();
          }}
        />
      )}
    </div>
  );
}

function ResponseDrawer({
  response,
  canWrite,
  currentUserId,
  onClose,
  onChanged,
}: {
  response: ResponseAction;
  canWrite: boolean;
  currentUserId: number;
  onClose: () => void;
  onChanged: (updated: ResponseAction) => void;
}) {
  const [comments, setComments] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const ownRequest = response.requested_by === currentUserId;
  const ai = response.parameters?.ai_recommendation as
    | { description?: string; rationale?: string; assessment?: string; confidence?: number }
    | undefined;

  async function run(action: () => Promise<ResponseAction>, message: (r: ResponseAction) => string) {
    setBusy(true);
    setError("");

    try {
      const updated = await action();
      setSuccess(message(updated));
      onChanged(updated);
    } catch (err) {
      setError(errorText(err, "The action failed."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer eyebrow={`RESPONSE #${response.id}`} title={readable(response.action_name)} onClose={onClose} wide>
      <div className="ui-badges">
        <StatusBadge status={response.status} />
        <span className="ui-muted">{response.source === "AUTOMATED" ? "Requested by a SEER policy" : "Requested by an analyst"}</span>
      </div>

      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      <KeyValues
        rows={[
          ["Target", target(response)],
          ["Alert", `#${response.alert_id}`],
          ["Incident", response.incident_id ? `#${response.incident_id}` : null],
          ["Requested", formatTime(response.requested_at)],
          ["Approved", response.approved_at ? formatTime(response.approved_at) : null],
          ["Finished", response.completed_at ? formatTime(response.completed_at) : null],
          ["Error", response.error_message],
        ]}
      />

      {canWrite && response.status === "PENDING_APPROVAL" && (
        <Section title="Decision">
          {ownRequest ? (
            <p className="ui-warning-text">You requested this action, so another analyst must approve it.</p>
          ) : (
            <>
              <Field label="Comment" hint="Recorded in the audit log with your decision.">
                <textarea className="ui-textarea" value={comments} onChange={(e) => setComments(e.target.value)} />
              </Field>
              <div className="ui-actions">
                <button
                  className="primary-button"
                  disabled={busy}
                  onClick={() => void run(() => soc.decide(response.id, "APPROVED", comments), (r) => `Approved and executed: ${readable(r.status)}.`)}
                >
                  Approve and run
                </button>
                <button
                  className="secondary-button ds-danger"
                  disabled={busy}
                  onClick={() => void run(() => soc.decide(response.id, "REJECTED", comments), () => "Rejected.")}
                >
                  Reject
                </button>
              </div>
            </>
          )}
        </Section>
      )}

      {canWrite && response.status === "APPROVED" && (
        <div className="ui-actions">
          <button className="primary-button" disabled={busy} onClick={() => void run(() => soc.execute(response.id), (r) => `Executed: ${readable(r.status)}.`)}>
            Run now
          </button>
        </div>
      )}

      {/* A finished block, lock, quarantine, removal or isolation can be reversed if it was a mistake. */}
      {canWrite &&
        response.status === "SUCCEEDED" &&
        UNDOABLE.includes(response.action_name) &&
        !(response.execution_result as { dry_run?: boolean } | null)?.dry_run && (
          <div className="ui-actions">
            <button className="secondary-button" disabled={busy} onClick={() => void run(() => soc.undo(response.id), () => "Undo sent. The machine reverses it within seconds.")}>
              Undo now
            </button>
          </div>
        )}

      {ai && (
        <Section title="AI recommendation (advisory)">
          <KeyValues
            rows={[
              ["Assessment", ai.assessment ? readable(ai.assessment) : null],
              ["Confidence", typeof ai.confidence === "number" ? `${Math.round(ai.confidence * 100)}%` : null],
              ["Recommendation", ai.description],
              ["Why", ai.rationale],
            ]}
          />
        </Section>
      )}

      <Section title="Parameters">
        <pre className="ds-code">{JSON.stringify(response.parameters, null, 2)}</pre>
      </Section>

      {response.execution_result && (
        <Section title="Result">
          <pre className="ds-code">{JSON.stringify(response.execution_result, null, 2)}</pre>
        </Section>
      )}
    </Drawer>
  );
}
