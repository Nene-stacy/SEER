import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowRight, CheckCircle2, MessageSquare, RefreshCw, Search, ShieldAlert, Trash2, Zap } from "lucide-react";

import { api, type AiReading, type Alert, type AlertFilters, type SecurityEvent } from "../lib/api";
import { askDialog, confirmDialog } from "../components/Dialog";
import { soc, type InvestigationNote, type ResponseAction } from "../lib/soc";
import {
  Drawer,
  Empty,
  ErrorBanner,
  KeyValues,
  Section,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
  Toolbar,
} from "../components/ui";
import { errorText, formatTime, readable, severityLabel, timeAgo } from "../lib/format";
import {
  AIPanel,
  CreateIncidentModal,
  InvestigationPanel,
  RequestResponseModal,
} from "./alertTools";

export default function AlertsPage({
  canWrite,
  isAdmin = false,
  initial,
  onChanged,
}: {
  canWrite: boolean;
  isAdmin?: boolean;
  /** Filters (and an alert to open) chosen on the Overview. */
  initial?: AlertView;
  onChanged: () => void;
}) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState(severityChoice(initial));
  const [status, setStatus] = useState(initial?.status ?? "");
  const [source, setSource] = useState(initial?.source ?? "");
  const [sources, setSources] = useState<string[]>([]);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [checked, setChecked] = useState<Set<number>>(new Set());
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const filters = useMemo<AlertFilters>(() => {
    const chosen: AlertFilters = { status: status || undefined, source: source || undefined };

    if (severity === "high") chosen.min_severity = 4;
    else if (severity) chosen.severity = Number(severity);

    return chosen;
  }, [status, severity, source]);

  const load = useCallback(async (more = false) => {
    setLoading(true);
    setError("");

    try {
      const page = await api.getAlertsPage({ ...filters, limit: PAGE, offset: more ? alerts.length : 0 });
      setAlerts((current) => (more ? [...current, ...page.items] : page.items));
      setTotal(page.total);

      if (!more) setChecked(new Set());
    } catch (err) {
      setError(errorText(err, "Unable to load alerts."));
    } finally {
      setLoading(false);
    }
    // alerts.length is read only for "load more"; a new filter starts over.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters]);

  useEffect(() => {
    void load();
  }, [load]);

  // Sources for the filter, from the database-wide counts.
  useEffect(() => {
    api
      .getAlertStats()
      .then((stats) => setSources(Object.keys(stats.by_source ?? {})))
      .catch(() => undefined);
  }, []);

  // Opened from the Overview with one alert in mind.
  useEffect(() => {
    if (!initial?.openId) return;
    soc.alert(initial.openId).then(setSelected).catch(() => undefined);
  }, [initial?.openId]);

  const visible = useMemo(() => {
    const term = search.toLowerCase();

    if (!term) return alerts;

    return alerts.filter(
      (alert) =>
        alert.title?.toLowerCase().includes(term) ||
        alert.source?.toLowerCase().includes(term) ||
        alert.rule_name?.toLowerCase().includes(term) ||
        String(alert.id).includes(term),
    );
  }, [alerts, search]);

  const allVisibleChecked = visible.length > 0 && visible.every((alert) => checked.has(alert.id));

  function toggle(id: number) {
    setChecked((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAll() {
    setChecked(allVisibleChecked ? new Set() : new Set(visible.map((alert) => alert.id)));
  }

  function refreshAll() {
    void load();
    onChanged();
  }

  function report(result: { deleted: number; kept: { id: number; reason: string }[] }) {
    const kept = result.kept.filter((row) => row.reason !== "No such alert.");
    const parts = [`${result.deleted} alert${result.deleted === 1 ? "" : "s"} deleted.`];

    if (kept.length) {
      parts.push(
        `${kept.length} kept because work still depends on ${kept.length === 1 ? "it" : "them"}: ` +
          kept.slice(0, 3).map((row) => `#${row.id} (${row.reason.split(".")[0].toLowerCase()})`).join(", ") +
          (kept.length > 3 ? ", …" : "") + ".",
      );
    }

    setSuccess(parts.join(" "));
  }

  async function deleteChecked() {
    const ids = [...checked];

    if (
      !(await confirmDialog({
        title: `Delete ${ids.length} alert${ids.length === 1 ? "" : "s"}?`,
        message:
          "Their notes, finished responses and playbook runs go with them. The events " +
          "they were raised from are kept, and the deletion is recorded in the audit log.\n\n" +
          "Alerts in an incident still being handled, or with a response or playbook still " +
          "running, are kept.",
        confirmLabel: "Delete",
        danger: true,
      }))
    ) {
      return;
    }

    setError("");
    setSuccess("");

    try {
      report(await api.deleteAlerts(ids));
      setSelected(null);
      refreshAll();
    } catch (err) {
      setError(errorText(err, "The alerts could not be deleted."));
    }
  }

  async function clearResolved() {
    const answer = await askDialog({
      title: "Delete old resolved alerts?",
      message:
        "Every resolved alert detected longer ago than this is deleted, with its notes " +
        "and finished responses. Open and acknowledged alerts are never touched.",
      label: "Older than (days)",
      placeholder: "30",
      confirmLabel: "Delete resolved alerts",
      danger: true,
    });

    if (answer === null) return;

    const days = Number(answer);

    if (!Number.isInteger(days) || days < 0 || days > 3650) {
      setError("Enter a whole number of days, for example 30.");
      return;
    }

    setError("");
    setSuccess("");

    try {
      const result = await api.deleteResolvedAlerts(days);
      setSuccess(
        `${result.deleted} resolved alert${result.deleted === 1 ? "" : "s"} deleted` +
          (result.kept ? `; ${result.kept} kept because an incident or response still depends on them.` : "."),
      );
      refreshAll();
    } catch (err) {
      setError(errorText(err, "The resolved alerts could not be deleted."));
    }
  }

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      <section className="panel ev-panel">
        <Toolbar>
          <div className="search-box">
            <Search size={17} />
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search title, rule, source or #id..." />
          </div>
          <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            <option value="">All statuses</option>
            <option value="OPEN">Open</option>
            <option value="ACKNOWLEDGED">Acknowledged</option>
            <option value="RESOLVED">Resolved</option>
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            <option value="high">High and Critical</option>
            {[5, 4, 3, 2, 1].map((value) => (
              <option key={value} value={String(value)}>{severityLabel(value)}</option>
            ))}
          </select>
          <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Source">
            <option value="">All sources</option>
            {[...new Set([...sources, ...(source ? [source] : [])])].map((name) => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
          <button className="secondary-button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} />
            Refresh
          </button>
          {isAdmin && (
            <button className="secondary-button" onClick={() => void clearResolved()}>
              <Trash2 size={15} /> Clear resolved
            </button>
          )}
        </Toolbar>

        <div className="table-info ev-info alerts-info">
          <span>
            Showing {visible.length.toLocaleString()} of {total.toLocaleString()} alert{total === 1 ? "" : "s"}
          </span>
          {isAdmin && checked.size > 0 && (
            <span className="alerts-selection">
              {checked.size} selected
              <button className="text-button" onClick={() => setChecked(new Set())}>Clear</button>
              <button className="secondary-button alerts-delete" onClick={() => void deleteChecked()}>
                <Trash2 size={14} /> Delete
              </button>
            </span>
          )}
        </div>

        {visible.length === 0 ? (
          <Empty icon={<CheckCircle2 size={27} />} title={loading ? "Loading alerts..." : "No alerts to show"} text="Nothing matches the current filters." />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  {isAdmin && (
                    <th className="check-cell">
                      <input
                        type="checkbox"
                        aria-label="Select all shown alerts"
                        checked={allVisibleChecked}
                        onChange={toggleAll}
                      />
                    </th>
                  )}
                  <th>Alert</th>
                  <th>Source</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Detected</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((alert) => (
                  <tr
                    key={alert.id}
                    className={selected?.id === alert.id ? "ev-row-selected" : ""}
                    onClick={() => setSelected(alert)}
                  >
                    {isAdmin && (
                      <td className="check-cell" onClick={(event) => event.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`Select alert #${alert.id}`}
                          checked={checked.has(alert.id)}
                          onChange={() => toggle(alert.id)}
                        />
                      </td>
                    )}
                    <td className="alert-title-cell">
                      <strong>{alert.title}</strong>
                      <span>{alert.rule_name || alert.alert_type} · #{alert.id}</span>
                    </td>
                    <td>{alert.source}</td>
                    <td><SeverityBadge value={alert.severity} /></td>
                    <td><StatusBadge status={alert.status} /></td>
                    <td className="date-cell">{formatTime(alert.detected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {alerts.length < total && (
          <div className="load-more">
            <button className="secondary-button" disabled={loading} onClick={() => void load(true)}>
              Load {Math.min(PAGE, total - alerts.length)} more
            </button>
          </div>
        )}
      </section>

      {selected && (
        <AlertDrawer
          alert={selected}
          canWrite={canWrite}
          canDelete={isAdmin}
          onClose={() => setSelected(null)}
          onChanged={(updated) => {
            if (updated) setSelected(updated);
            refreshAll();
          }}
          onDeleted={(message) => {
            setSelected(null);
            setSuccess(message);
            refreshAll();
          }}
        />
      )}
    </div>
  );
}

const PAGE = 100;

/** What the Overview asks the Alerts page to show. */
export interface AlertView {
  status?: string;
  severity?: number;
  /** 4 shows High and Critical. */
  min_severity?: number;
  source?: string;
  /** An alert to open straight away. */
  openId?: number;
}

function severityChoice(view?: AlertView): string {
  if (view?.min_severity === 4) return "high";
  return view?.severity ? String(view.severity) : "";
}

// ---------------------------------------------------------
// Alert detail
// ---------------------------------------------------------

export function AlertDrawer({
  alert,
  canWrite,
  canDelete = false,
  onClose,
  onChanged,
  onDeleted,
}: {
  alert: Alert;
  canWrite: boolean;
  canDelete?: boolean;
  onClose: () => void;
  onChanged: (updated?: Alert) => void;
  onDeleted?: (message: string) => void;
}) {
  const [event, setEvent] = useState<SecurityEvent | null>(null);
  const [notes, setNotes] = useState<InvestigationNote[]>([]);
  const [responses, setResponses] = useState<ResponseAction[]>([]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [modal, setModal] = useState<"" | "respond" | "incident">("");

  async function explain() {
    setBusy(true);
    setError("");

    try {
      onChanged(await soc.explainAlert(alert.id));
    } catch (err) {
      setError(errorText(err, "SEER could not read this alert."));
    } finally {
      setBusy(false);
    }
  }

  const loadDetails = useCallback(async () => {
    setError("");

    try {
      const [noteRows, responseRows] = await Promise.all([
        soc.notes(alert.id),
        soc.responses({ alert_id: alert.id }),
      ]);
      setNotes(noteRows);
      setResponses(responseRows);
    } catch (err) {
      setError(errorText(err, "Unable to load alert details."));
    }

    if (alert.event_id) {
      api.getEvent(alert.event_id).then(setEvent).catch(() => setEvent(null));
    } else {
      setEvent(null);
    }
  }, [alert.id, alert.event_id]);

  useEffect(() => {
    void loadDetails();
  }, [loadDetails]);

  async function changeStatus(next: string) {
    setBusy(true);
    setError("");

    try {
      const updated = await soc.setAlertStatus(alert.id, next);
      setSuccess(`Alert marked ${readable(next)}.`);
      onChanged(updated);
    } catch (err) {
      setError(errorText(err, "Unable to change the status."));
    } finally {
      setBusy(false);
    }
  }

  async function addNote() {
    if (!note.trim()) return;
    setBusy(true);

    try {
      await soc.addNote(alert.id, note.trim());
      setNote("");
      setNotes(await soc.notes(alert.id));
    } catch (err) {
      setError(errorText(err, "Unable to save the note."));
    } finally {
      setBusy(false);
    }
  }

  async function deleteThis() {
    if (
      !(await confirmDialog({
        title: `Delete alert #${alert.id}?`,
        message:
          `"${alert.title}" is deleted with its notes and finished responses. The event it ` +
          "was raised from is kept, and the deletion is recorded in the audit log.",
        confirmLabel: "Delete alert",
        danger: true,
      }))
    ) {
      return;
    }

    setBusy(true);
    setError("");

    try {
      const result = await api.deleteAlerts([alert.id]);

      if (result.deleted === 1) {
        onDeleted?.(`Alert #${alert.id} deleted.`);
      } else {
        setError(result.kept[0]?.reason ?? "The alert could not be deleted.");
      }
    } catch (err) {
      setError(errorText(err, "The alert could not be deleted."));
    } finally {
      setBusy(false);
    }
  }

  const status = alert.status.toUpperCase();

  return (
    <Drawer eyebrow={`ALERT #${alert.id} · ${alert.source}`} title={alert.title} onClose={onClose} wide>
      <div className="ui-badges">
        <SeverityBadge value={alert.severity} />
        <StatusBadge status={alert.status} />
        <span className="ui-muted">Detected {timeAgo(alert.detected_at)}</span>
      </div>

      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      {canWrite && (
        <div className="ui-actions">
          {status === "OPEN" && (
            <button className="primary-button" disabled={busy} onClick={() => void changeStatus("ACKNOWLEDGED")}>
              Acknowledge
            </button>
          )}
          {status === "ACKNOWLEDGED" && (
            <>
              <button className="primary-button" disabled={busy} onClick={() => void changeStatus("RESOLVED")}>
                Resolve
              </button>
              <button className="secondary-button" disabled={busy} onClick={() => void changeStatus("OPEN")}>
                Reopen
              </button>
            </>
          )}
          <button className="secondary-button" onClick={() => setModal("respond")}>
            <Zap size={14} /> Respond
          </button>
          <button className="secondary-button" onClick={() => setModal("incident")}>
            <ShieldAlert size={14} /> Create incident
          </button>
          {canDelete && onDeleted && (
            <button className="secondary-button ds-danger" disabled={busy} onClick={() => void deleteThis()}>
              <Trash2 size={14} /> Delete
            </button>
          )}
        </div>
      )}

      <p className="ev-drawer-message">{alert.description}</p>

      <Section
        title="What SEER makes of it"
        actions={
          canWrite && (
            <button className="secondary-button" disabled={busy} onClick={() => void explain()}>
              {alert.ai_recommendation ? "Read it again" : "Ask SEER"}
            </button>
          )
        }
      >
        {alert.ai_recommendation ? (
          <AiReadingView reading={alert.ai_recommendation} />
        ) : (
          <p className="ui-muted">
            No reading yet. SEER reads every alert when it is raised, so this usually
            means the local AI model was not running at the time.
          </p>
        )}
      </Section>

      {event && (
        <Section title="Triggering event">
          <KeyValues
            rows={[
              ["Time", formatTime(event.timestamp)],
              ["Event type", readable(event.event_type)],
              ["Source IP", event.source_ip],
              ["Destination", [event.destination_ip, event.destination_port].filter(Boolean).join(":") || null],
              ["User", event.username],
              ["Host", event.hostname],
              ["Process", event.process_command_line || event.process_name],
              ["MITRE", event.mitre_techniques?.join(", ") || null],
            ]}
          />
        </Section>
      )}

      <Section title="Investigate">
        <InvestigationPanel alertId={alert.id} canRun={canWrite} />
        <AIPanel alertId={alert.id} canRun={canWrite} />
      </Section>

      <Section title={`Responses (${responses.length})`}>
        {responses.length === 0 ? (
          <p className="ui-muted">No responses yet. Use Respond, or set up Response Policies to automate them.</p>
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
                <span className="ui-muted">
                  {item.source === "AUTOMATED" ? "automated" : "analyst"} · {timeAgo(item.requested_at)}
                </span>
                {item.error_message && <div className="ui-error-text">{item.error_message}</div>}
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={`Investigation notes (${notes.length})`}>
        {notes.map((item) => (
          <div className="ui-note" key={item.id}>
            <span className="ui-muted">{formatTime(item.created_at)}</span>
            <p>{item.note}</p>
          </div>
        ))}
        {canWrite && (
          <div className="ui-note-form">
            <textarea
              className="ui-textarea"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Record a finding: what you checked and what you concluded..."
            />
            <button className="secondary-button" onClick={() => void addNote()} disabled={busy || !note.trim()}>
              <MessageSquare size={14} /> Add note
            </button>
          </div>
        )}
      </Section>

      {modal === "respond" && (
        <RequestResponseModal
          alert={alert}
          suggestedIp={event?.source_ip}
          onClose={() => setModal("")}
          onDone={(message) => {
            setModal("");
            setSuccess(message);
            void loadDetails();
          }}
        />
      )}

      {modal === "incident" && (
        <CreateIncidentModal
          alerts={[alert]}
          onClose={() => setModal("")}
          onCreated={(id) => {
            setModal("");
            setSuccess(`Incident #${id} created. Open Incidents to manage it.`);
          }}
        />
      )}
    </Drawer>
  );
}



/**
 * SEER's reading of an alert, in the order a person needs it: what it thinks
 * happened, how sure it is, then what to do about it.
 */
function AiReadingView({ reading }: { reading: AiReading }) {
  const steps = reading.recommended_actions ?? [];

  // When the only suggestion is to do nothing, the useful heading is why
  // it can be left alone, not a list of actions to take.
  const nothingToDo =
    steps.length > 0 && steps.every((step) => step.action_type === "no_action");

  return (
    <div className="ai-reading">
      {reading.summary && <p>{reading.summary}</p>}

      {reading.assessment && (
        <p className="ui-muted">
          Assessment: {readable(reading.assessment)}
          {typeof reading.confidence === "number" &&
            ` \u00b7 confidence ${Math.round(reading.confidence * 100)}%`}
        </p>
      )}

      {steps.length > 0 && (
        <>
          <h5>{nothingToDo ? "Why this can be left alone" : "What SEER suggests"}</h5>
          <ol className="playbook-steps">
            {steps.map((step, index) => (
              <li key={index}>
                <strong>{step.description ?? readable(step.action_type ?? "")}</strong>
                {step.rationale && <p className="ui-muted">{step.rationale}</p>}
              </li>
            ))}
          </ol>
        </>
      )}

      <p className="ui-muted">
        This comes from a local AI model. It is advice to check against the evidence,
        not a decision: nothing runs because the model suggested it.
      </p>
    </div>
  );
}
