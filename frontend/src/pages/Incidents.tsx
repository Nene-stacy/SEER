import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowRight, Clock3, Plus, RefreshCw, Search, ShieldAlert, Zap } from "lucide-react";

import type { Alert } from "../lib/api";
import {
  soc,
  type Incident,
  type ResponseAction,
  type TimelineEntry,
  type UserSummary,
} from "../lib/soc";
import {
  Drawer,
  Empty,
  ErrorBanner,
  Field,
  IncidentSeverityBadge,
  KeyValues,
  Section,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
  Toolbar,
} from "../components/ui";
import { errorText, formatTime, readable, timeAgo } from "../lib/format";
import { CreateIncidentModal, RequestResponseModal } from "./alertTools";

// Mirrors the backend's allowed incident lifecycle.
const TRANSITIONS: Record<string, string[]> = {
  OPEN: ["INVESTIGATING", "MONITORING", "CLOSED"],
  INVESTIGATING: ["CONTAINED", "MONITORING", "RESOLVED"],
  MONITORING: ["INVESTIGATING", "RESOLVED", "CLOSED"],
  CONTAINED: ["INVESTIGATING", "MONITORING", "RESOLVED"],
  RESOLVED: ["CLOSED", "INVESTIGATING", "MONITORING"],
  CLOSED: ["INVESTIGATING"],
};

const RESOLUTIONS = [
  "TRUE_POSITIVE",
  "FALSE_POSITIVE",
  "BENIGN_ACTIVITY",
  "DUPLICATE",
  "ACCEPTED_RISK",
  "OTHER",
];

export default function IncidentsPage({ canWrite }: { canWrite: boolean }) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      setIncidents(await soc.incidents(status || undefined));
    } catch (err) {
      setError(errorText(err, "Unable to load incidents."));
    } finally {
      setLoading(false);
    }
  }, [status]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (canWrite) soc.assignableUsers().then(setUsers).catch(() => setUsers([]));
  }, [canWrite]);

  const emails = useMemo(() => new Map(users.map((u) => [u.id, u.email])), [users]);

  const visible = incidents.filter((incident) => {
    const term = search.toLowerCase();
    return !term || incident.title.toLowerCase().includes(term) || String(incident.id).includes(term);
  });

  const counts = {
    open: incidents.filter((i) => !["RESOLVED", "CLOSED"].includes(i.status)).length,
    critical: incidents.filter((i) => i.priority === "CRITICAL" && i.status !== "CLOSED").length,
    unassigned: incidents.filter((i) => !i.assigned_to && i.status !== "CLOSED").length,
  };

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />

      <section className="metric-grid ui-metrics-3">
        <div className="metric-card"><p>Active incidents</p><strong>{counts.open}</strong><span>Not yet resolved or closed</span></div>
        <div className="metric-card"><p>Critical priority</p><strong>{counts.critical}</strong><span>Active and critical</span></div>
        <div className="metric-card"><p>Unassigned</p><strong>{counts.unassigned}</strong><span>Need an owner</span></div>
      </section>

      <section className="panel ev-panel">
        <Toolbar>
          <div className="search-box">
            <Search size={17} />
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search title or #id..." />
          </div>
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            {Object.keys(TRANSITIONS).map((item) => <option key={item} value={item}>{readable(item)}</option>)}
          </select>
          <button className="secondary-button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh
          </button>
          {canWrite && (
            <button className="primary-button" onClick={() => setCreating(true)}>
              <Plus size={15} /> New incident
            </button>
          )}
        </Toolbar>

        {visible.length === 0 ? (
          <Empty
            icon={<ShieldAlert size={27} />}
            title={loading ? "Loading incidents..." : "No incidents"}
            text="Create one from an alert, or let a create_incident response policy open them automatically."
          />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Priority</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Alerts</th>
                  <th>Owner</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((incident) => (
                  <tr
                    key={incident.id}
                    className={selectedId === incident.id ? "ev-row-selected" : ""}
                    onClick={() => setSelectedId(incident.id)}
                  >
                    <td className="alert-title-cell">
                      <strong>{incident.title}</strong>
                      <span>#{incident.id} · {incident.created_by ? "created by analyst" : "created by SEER"}</span>
                    </td>
                    <td>{readable(incident.priority)}</td>
                    <td><IncidentSeverityBadge value={incident.severity} /></td>
                    <td><StatusBadge status={incident.status} /></td>
                    <td>{incident.alert_count}</td>
                    <td>{incident.assigned_to ? emails.get(incident.assigned_to) ?? `User #${incident.assigned_to}` : "—"}</td>
                    <td className="date-cell">{timeAgo(incident.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedId !== null && (
        <IncidentDrawer
          incidentId={selectedId}
          users={users}
          canWrite={canWrite}
          onClose={() => setSelectedId(null)}
          onChanged={() => void load()}
        />
      )}

      {creating && (
        <CreateIncidentModal
          onClose={() => setCreating(false)}
          onCreated={(id) => {
            setCreating(false);
            void load();
            setSelectedId(id);
          }}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------
// Incident detail
// ---------------------------------------------------------

function IncidentDrawer({
  incidentId,
  users,
  canWrite,
  onClose,
  onChanged,
}: {
  incidentId: number;
  users: UserSummary[];
  canWrite: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [incident, setIncident] = useState<Incident | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [responses, setResponses] = useState<ResponseAction[]>([]);
  const [timeline, setTimeline] = useState<TimelineEntry[]>([]);
  const [nextStatus, setNextStatus] = useState("");
  const [resolution, setResolution] = useState("");
  const [resolutionNotes, setResolutionNotes] = useState("");
  const [attachId, setAttachId] = useState("");
  const [respondTo, setRespondTo] = useState<Alert | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const load = useCallback(async () => {
    setError("");

    try {
      const data = await soc.incident(incidentId);
      setIncident(data);

      const [alertRows, responseRows, timelineRows] = await Promise.all([
        Promise.all(data.alert_ids.map((id) => soc.alert(id).catch(() => null))),
        soc.responses({ incident_id: incidentId }),
        soc.timeline(incidentId),
      ]);

      setAlerts(alertRows.filter((item): item is Alert => item !== null));
      setResponses(responseRows);
      setTimeline(timelineRows);
    } catch (err) {
      setError(errorText(err, "Unable to load the incident."));
    }
  }, [incidentId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function act(run: () => Promise<unknown>, message: string) {
    setBusy(true);
    setError("");
    setSuccess("");

    try {
      await run();
      setSuccess(message);
      await load();
      onChanged();
    } catch (err) {
      setError(errorText(err, "The change could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  if (!incident) {
    return (
      <Drawer title="Loading incident..." onClose={onClose} wide>
        <ErrorBanner message={error} />
      </Drawer>
    );
  }

  const options = TRANSITIONS[incident.status] ?? [];
  const closing = nextStatus === "CLOSED";
  const owner = users.find((u) => u.id === incident.assigned_to);

  return (
    <Drawer eyebrow={`INCIDENT #${incident.id}`} title={incident.title} onClose={onClose} wide>
      <div className="ui-badges">
        <StatusBadge status={incident.status} />
        <IncidentSeverityBadge value={incident.severity} />
        <span className="ui-muted">{readable(incident.priority)} priority</span>
      </div>

      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      {incident.description && <p className="ev-drawer-message">{incident.description}</p>}

      <KeyValues
        rows={[
          ["Owner", owner?.email ?? (incident.assigned_to ? `User #${incident.assigned_to}` : "Unassigned")],
          ["Created", `${formatTime(incident.created_at)} · ${incident.created_by ? "by an analyst" : "automatically by SEER"}`],
          ["Resolved", incident.resolved_at ? formatTime(incident.resolved_at) : null],
          ["Closed", incident.closed_at ? formatTime(incident.closed_at) : null],
          ["Resolution", incident.resolution ? readable(incident.resolution) : null],
          ["Resolution notes", incident.resolution_notes],
        ]}
      />

      {canWrite && (
        <Section title="Manage">
          <div className="ui-grid-2">
            <Field label="Change status">
              <div className="ui-inline">
                <select className="ui-select" value={nextStatus} onChange={(e) => setNextStatus(e.target.value)}>
                  <option value="">Choose…</option>
                  {options.map((item) => <option key={item} value={item}>{readable(item)}</option>)}
                </select>
                {!closing && (
                  <button
                    className="primary-button"
                    disabled={!nextStatus || busy}
                    onClick={() => void act(() => soc.setIncidentStatus(incident.id, { status: nextStatus }), `Status changed to ${readable(nextStatus)}.`).then(() => setNextStatus(""))}
                  >
                    Apply
                  </button>
                )}
              </div>
            </Field>

            <Field label="Owner">
              <select
                className="ui-select"
                value={incident.assigned_to ?? ""}
                disabled={busy}
                onChange={(e) => {
                  const value = e.target.value ? Number(e.target.value) : null;
                  void act(() => soc.assignIncident(incident.id, value), value ? "Incident assigned." : "Incident unassigned.");
                }}
              >
                <option value="">Unassigned</option>
                {users.map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </select>
            </Field>
          </div>

          {closing && (
            <div className="ui-callout">
              <Field label="Resolution">
                <select className="ui-select" value={resolution} onChange={(e) => setResolution(e.target.value)}>
                  <option value="">Choose…</option>
                  {RESOLUTIONS.map((item) => <option key={item} value={item}>{readable(item)}</option>)}
                </select>
              </Field>
              <Field label="Resolution notes" hint="Required: what happened and what was done.">
                <textarea className="ui-textarea" value={resolutionNotes} onChange={(e) => setResolutionNotes(e.target.value)} />
              </Field>
              {incident.status === "OPEN" && resolution === "TRUE_POSITIVE" && (
                <p className="ui-warning-text">A real (true-positive) incident must be investigated and resolved before it can be closed.</p>
              )}
              <button
                className="primary-button"
                disabled={busy || !resolution || !resolutionNotes.trim()}
                onClick={() =>
                  void act(
                    () => soc.setIncidentStatus(incident.id, { status: "CLOSED", resolution, resolution_notes: resolutionNotes }),
                    "Incident closed."
                  ).then(() => setNextStatus(""))
                }
              >
                Close incident
              </button>
            </div>
          )}
        </Section>
      )}

      <Section title={`Alerts (${alerts.length})`}>
        {alerts.length === 0 && <p className="ui-muted">No alerts attached.</p>}
        <ul className="ui-list">
          {alerts.map((alert) => (
            <li key={alert.id} className="ui-list-row">
              <span>
                <SeverityBadge value={alert.severity} /> #{alert.id} {alert.title} <StatusBadge status={alert.status} />
              </span>
              {canWrite && (
                <span className="ui-inline">
                  <button className="text-button" onClick={() => setRespondTo(alert)}>
                    <Zap size={12} /> Respond
                  </button>
                  <button
                    className="text-button ds-danger"
                    disabled={busy}
                    onClick={() => void act(() => soc.detachAlert(incident.id, alert.id), `Alert #${alert.id} removed.`)}
                  >
                    Remove
                  </button>
                </span>
              )}
            </li>
          ))}
        </ul>
        {canWrite && (
          <div className="ui-inline">
            <input className="ui-input ui-input-small" value={attachId} onChange={(e) => setAttachId(e.target.value)} placeholder="Alert #" />
            <button
              className="secondary-button"
              disabled={busy || !Number(attachId)}
              onClick={() => void act(() => soc.attachAlert(incident.id, Number(attachId)), `Alert #${attachId} attached.`).then(() => setAttachId(""))}
            >
              Attach alert
            </button>
          </div>
        )}
      </Section>

      <Section title={`Responses (${responses.length})`}>
        {responses.length === 0 ? (
          <p className="ui-muted">No responses for this incident yet.</p>
        ) : (
          <ul className="ui-list">
            {responses.map((item) => (
              <li key={item.id}>
                #{item.id} <strong>{readable(item.action_name)}</strong>{" "}
                {typeof item.parameters?.ip === "string" && (
                  <span className="inline-icon-text">
                    <ArrowRight size={13} aria-hidden="true" /> {item.parameters.ip}{" "}
                  </span>
                )}
                <StatusBadge status={item.status} />{" "}
                <span className="ui-muted">{item.source === "AUTOMATED" ? "automated" : "analyst"} · {timeAgo(item.requested_at)}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Timeline">
        {timeline.length === 0 ? (
          <p className="ui-muted">No activity recorded yet.</p>
        ) : (
          <ol className="ui-timeline">
            {timeline.map((entry, index) => (
              <li key={`${entry.at}-${index}`}>
                <Clock3 size={12} />
                <div>
                  <strong>{readable(entry.action)}</strong>
                  {entry.kind === "response" && typeof entry.details.status === "string" && (
                    <> <StatusBadge status={entry.details.status} /></>
                  )}
                  <span className="ui-muted"> · {entry.actor} · {formatTime(entry.at)}</span>
                  {typeof entry.details.error === "string" && entry.details.error && (
                    <div className="ui-error-text">{entry.details.error}</div>
                  )}
                </div>
              </li>
            ))}
          </ol>
        )}
      </Section>

      {respondTo && (
        <RequestResponseModal
          alert={respondTo}
          incidentId={incident.id}
          onClose={() => setRespondTo(null)}
          onDone={(message) => {
            setRespondTo(null);
            setSuccess(message);
            void load();
          }}
        />
      )}
    </Drawer>
  );
}
