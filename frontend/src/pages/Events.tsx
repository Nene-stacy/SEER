import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  Inbox,
  RefreshCw,
  Search,
  X,
  ArrowRight,
} from "lucide-react";

import {
  api,
  type EventFacets,
  type EventFilters,
  type SecurityEvent,
} from "../lib/api";

const PAGE_SIZE = 100;

const TIME_RANGES = [
  { label: "Last hour", hours: 1 },
  { label: "Last 24 hours", hours: 24 },
  { label: "Last 7 days", hours: 24 * 7 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "All time", hours: 0 },
];

function severityLabel(value: number) {
  if (value >= 5) return "Critical";
  if (value >= 4) return "High";
  if (value >= 3) return "Medium";
  if (value >= 2) return "Low";
  return "Info";
}

function readable(value: string) {
  return value.replace(/_/g, " ");
}

function formatTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

export default function EventsPage({
  initialQuery = "",
}: {
  initialQuery?: string;
}) {
  const [search, setSearch] = useState(initialQuery);
  const [query, setQuery] = useState(initialQuery);
  const [source, setSource] = useState("");
  const [eventType, setEventType] = useState("");
  const [minSeverity, setMinSeverity] = useState(0);
  const [hours, setHours] = useState(24);
  const [live, setLive] = useState(false);
  const [hideSyslog, setHideSyslog] = useState(true);

  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<EventFacets>({ sources: [], event_types: [] });
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  // Wait until the analyst stops typing before searching.
  const typingTimer = useRef<number | undefined>(undefined);

  function onSearchChange(value: string) {
    setSearch(value);
    window.clearTimeout(typingTimer.current);
    typingTimer.current = window.setTimeout(() => setQuery(value.trim()), 400);
  }

  const filters = useCallback(
    (offset = 0): EventFilters => ({
      q: query || undefined,
      source: source || undefined,
      event_type: eventType || undefined,
      min_severity: minSeverity || undefined,
      hours: hours || undefined,
      // Plain syslog lines ("Connection closed", pam_unix) are kept for
      // investigations but hidden by default so attacks stand out.
      exclude_event_type: hideSyslog && !eventType ? "syslog" : undefined,
      limit: PAGE_SIZE,
      offset,
    }),
    [query, source, eventType, minSeverity, hours, hideSyslog]
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [page, facetData] = await Promise.all([
        api.getEvents(filters(0)),
        api.getEventFacets(hours || undefined),
      ]);
      setEvents(page.items);
      setTotal(page.total);
      setFacets(facetData);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load events.");
    } finally {
      setLoading(false);
    }
  }, [filters, hours]);

  async function loadMore() {
    setLoading(true);

    try {
      const page = await api.getEvents(filters(events.length));
      setEvents((current) => [...current, ...page.items]);
      setTotal(page.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load more events.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(timer);
  }, [live, load]);

  function pivot(value: string) {
    setSearch(value);
    setQuery(value);
    setSelected(null);
  }

  function clearFilters() {
    setSearch("");
    setQuery("");
    setSource("");
    setEventType("");
    setMinSeverity(0);
  }

  const filtered = Boolean(query || source || eventType || minSeverity);

  return (
    <div className="ev-page">
      {error && (
        <div className="error-banner">
          <AlertCircle size={17} />
          {error}
        </div>
      )}

      <section className="panel ev-panel">
        <div className="ev-toolbar">
          <div className="search-box">
            <Search size={17} />
            <input
              value={search}
              onChange={(event) => onSearchChange(event.target.value)}
              placeholder="Search IP, user, host, process or message..."
            />
          </div>

          <select value={hours} onChange={(event) => setHours(Number(event.target.value))}>
            {TIME_RANGES.map((range) => (
              <option key={range.label} value={range.hours}>{range.label}</option>
            ))}
          </select>

          <select value={source} onChange={(event) => setSource(event.target.value)}>
            <option value="">All sources</option>
            {facets.sources.map((item) => (
              <option key={item.value} value={item.value}>
                {item.value} ({item.count})
              </option>
            ))}
          </select>

          <select value={eventType} onChange={(event) => setEventType(event.target.value)}>
            <option value="">All event types</option>
            {facets.event_types.map((item) => (
              <option key={item.value} value={item.value}>
                {readable(item.value)} ({item.count})
              </option>
            ))}
          </select>

          <select value={minSeverity} onChange={(event) => setMinSeverity(Number(event.target.value))}>
            <option value={0}>Any severity</option>
            <option value={2}>Low and above</option>
            <option value={3}>Medium and above</option>
            <option value={4}>High and above</option>
            <option value={5}>Critical only</option>
          </select>

          <label className="ev-live">
            <input
              type="checkbox"
              checked={hideSyslog}
              onChange={(event) => setHideSyslog(event.target.checked)}
            />
            Hide routine syslog
          </label>

          <label className="ev-live">
            <input type="checkbox" checked={live} onChange={(event) => setLive(event.target.checked)} />
            Live
          </label>

          <button className="secondary-button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} />
            Refresh
          </button>
        </div>

        <div className="table-info ev-info">
          <span>
            Showing {events.length.toLocaleString()} of {total.toLocaleString()} events
            {live && " · refreshing every 10 seconds"}
          </span>
          {filtered && (
            <button className="text-button" onClick={clearFilters}>Clear filters</button>
          )}
        </div>

        {events.length === 0 ? (
          <div className="empty-state">
            <Inbox size={27} />
            <strong>{loading ? "Loading events..." : "No events match"}</strong>
            <span>
              {filtered || hours
                ? "Try a longer time range or fewer filters."
                : "Connect a device under Data Sources to start collecting events."}
            </span>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Source</th>
                  <th>Host</th>
                  <th>From / To</th>
                  <th>User</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr
                    key={event.id}
                    className={selected?.id === event.id ? "ev-row-selected" : ""}
                    onClick={() => setSelected(event)}
                  >
                    <td className="date-cell">{formatTime(event.timestamp)}</td>
                    <td className="alert-title-cell">
                      <strong>{readable(event.event_type)}</strong>
                      <span className="ev-message">{event.message || event.rule_name || "—"}</span>
                    </td>
                    <td>{event.source}</td>
                    <td>{event.hostname || "—"}</td>
                    <td className="ev-network">
                      {event.source_ip || "—"}
                      {(event.destination_ip || event.destination_port) && (
                        <span className="inline-icon-text"><ArrowRight size={13} aria-label="to" /> {event.destination_ip || ""}{event.destination_port ? `:${event.destination_port}` : ""}</span>
                      )}
                    </td>
                    <td>{event.username || "—"}</td>
                    <td>
                      <span className={`severity-badge severity-badge-${event.severity}`}>
                        {severityLabel(event.severity)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {events.length < total && (
          <div className="ev-more">
            <button className="secondary-button" onClick={() => void loadMore()} disabled={loading}>
              Load {Math.min(PAGE_SIZE, total - events.length)} more
            </button>
          </div>
        )}
      </section>

      {selected && (
        <EventDetail event={selected} onClose={() => setSelected(null)} onPivot={pivot} />
      )}
    </div>
  );
}

// ---------------------------------------------------------
// Event detail drawer
// ---------------------------------------------------------

function EventDetail({
  event,
  onClose,
  onPivot,
}: {
  event: SecurityEvent;
  onClose: () => void;
  onPivot: (value: string) => void;
}) {
  const [full, setFull] = useState<SecurityEvent>(event);

  useEffect(() => {
    api.getEvent(event.id).then(setFull).catch(() => setFull(event));
  }, [event]);

  const pivotable = (value: string | null) =>
    value ? (
      <button className="ev-pivot" onClick={() => onPivot(value)} title="Show all events with this value">
        {value}
      </button>
    ) : null;

  const sections: { title: string; rows: [string, React.ReactNode][] }[] = [
    {
      title: "Summary",
      rows: [
        ["Time", formatTime(full.timestamp)],
        ["Event type", readable(full.event_type)],
        ["Severity", `${severityLabel(full.severity)} (${full.severity}/5)`],
        ["Source", full.source],
        ["Action / outcome", [full.action, full.outcome].filter(Boolean).join(" · ") || null],
        ["Status", full.event_status],
      ],
    },
    {
      title: "Network",
      rows: [
        ["Source IP", pivotable(full.source_ip)],
        ["Source port", full.source_port],
        ["Destination IP", pivotable(full.destination_ip)],
        ["Destination port", full.destination_port],
        ["Protocol", full.network_protocol],
      ],
    },
    {
      title: "Identity & host",
      rows: [
        ["User", pivotable(full.username)],
        ["Host", pivotable(full.hostname)],
        ["Agent", [full.agent_name, full.agent_id, full.agent_ip].filter(Boolean).join(" · ") || null],
        ["Logon type", full.logon_type],
        ["Auth package", full.authentication_package],
        ["Failure reason", full.failure_reason],
      ],
    },
    {
      title: "Process",
      rows: [
        ["Process", full.process_name],
        ["PID", full.process_id],
        ["Command line", full.process_command_line && <code className="ev-code">{full.process_command_line}</code>],
        ["Windows event ID", full.windows_event_id],
      ],
    },
    {
      title: "Detection",
      rows: [
        ["Rule", [full.rule_id, full.rule_name].filter(Boolean).join(" · ") || null],
        ["MITRE tactics", full.mitre_tactics?.join(", ") || null],
        ["MITRE techniques", full.mitre_techniques?.join(", ") || null],
      ],
    },
  ];

  return (
    <>
      <button className="ev-overlay" onClick={onClose} aria-label="Close event details" />
      <aside className="ev-drawer">
        <div className="ev-drawer-head">
          <div>
            <p className="eyebrow">EVENT #{full.id}</p>
            <h3>{readable(full.event_type)}</h3>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        {full.message && <p className="ev-drawer-message">{full.message}</p>}

        {sections.map((section) => {
          const rows = section.rows.filter(
            ([, value]) => value !== null && value !== undefined && value !== ""
          );

          if (rows.length === 0) return null;

          return (
            <div className="ev-section" key={section.title}>
              <h4>{section.title}</h4>
              <dl>
                {rows.map(([label, value]) => (
                  <div key={label}>
                    <dt>{label}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
            </div>
          );
        })}

        {full.event_metadata && Object.keys(full.event_metadata).length > 0 && (
          <div className="ev-section">
            <h4>Metadata</h4>
            <pre className="ds-code">{JSON.stringify(full.event_metadata, null, 2)}</pre>
          </div>
        )}

        <div className="ev-section">
          <h4>Original log (as received)</h4>
          <pre className="ds-code">{JSON.stringify(full.raw_data, null, 2)}</pre>
        </div>
      </aside>
    </>
  );
}
