
const API_BASE_URL = "/api/v1";

let accessToken: string | null = null;

export function setAccessToken(token: string | null) {
  accessToken = token;
}

export function getAccessToken() {
  return accessToken;
}

export async function request<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers);

  if (accessToken) {
    headers.set("Authorization", `Bearer ${accessToken}`);
  }

  if (
    options.body &&
    !(options.body instanceof FormData) &&
    !(options.body instanceof URLSearchParams)
  ) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;

  try {
    response = await fetch(`${API_BASE_URL}${endpoint}`, {
      ...options,
      headers,
    });
  } catch {
    throw new Error(
      "Cannot reach the SEER API. Check that the backend is running " +
        "(docker compose ps) and that the frontend proxy points to it."
    );
  }

  if (!response.ok) {
    const error = await response.json().catch(() => null);

    let message = `Request failed (${response.status})`;

    // FastAPI answers "Not Found" for routes that do not exist: the
    // running backend is older than this dashboard.
    if (response.status === 404 && error?.detail === "Not Found") {
      throw new Error(
        `The running SEER backend does not have ${endpoint.split("?")[0]} yet. ` +
          "Rebuild it so it matches this dashboard: docker compose up -d --build"
      );
    }

    if (response.status === 405) {
      throw new Error(
        "The running SEER backend is older than this dashboard. " +
          "Rebuild it: docker compose up -d --build"
      );
    }

    if (response.status >= 500 && !error?.detail) {
      throw new Error(
        `SEER's server hit an error (${response.status}). ` +
          "See the cause with: docker compose logs api --tail 50"
      );
    }

    if (Array.isArray(error?.detail)) {
      message = error.detail
        .map((item: { loc?: string[]; msg?: string }) => {
          const field = item.loc?.join(" → ") || "Request";
          return `${field}: ${item.msg || "Invalid value"}`;
        })
        .join("\n");
    } else if (typeof error?.detail === "string") {
      message = error.detail;
    } else if (typeof error?.message === "string") {
      message = error.message;
    }

    throw new Error(message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return response.json() as Promise<T>;
}

export interface LoginResponse {
  /** Present for an ordinary sign-in. */
  access_token?: string;
  token_type?: string;
  /** Present when the account has an authenticator app set up. */
  two_factor_required?: boolean;
  challenge?: string;
  backup_codes_remaining?: number | null;
}

export interface EngineStatus {
  nmap: { available: boolean; used_for: string; note: string };
  zap: { configured: boolean; available: boolean; used_for: string; note: string };
}

export interface TemplateStatus {
  source: string;
  label: string;
  runnable: number;
  downloaded: boolean;
  custom: number;
  fetched_at: string | null;
  updating: boolean;
  last_error: string | null;
  update_wait_seconds: number;
}

export interface VulnTarget {
  id: number;
  kind: "web" | "network" | "device" | "import" | "code";
  active_testing?: boolean;
  credentials?: { web_login: boolean; ssh: boolean };
  name: string;
  address: string | null;
  data_source_id: number | null;
  criticality: "normal" | "important" | "critical";
  auto_scan: boolean;
  scan_interval_hours: number;
  scan_hour_utc: number | null;
  enabled: boolean;
  created_at: string;
  last_scan_at: string | null;
  open_findings: number;
}

export interface WebLoginInput {
  login_url: string;
  username: string;
  password: string;
  username_field?: string;
  password_field?: string;
  logged_in_marker?: string | null;
}

export interface SshCredsInput {
  username: string;
  password?: string | null;
  private_key?: string | null;
  port?: number;
}

export interface VulnFinding {
  id: number;
  target_id: number;
  check: string;
  category?: "vulnerability" | "hardening";
  reference?: {
    cve: string | null;
    cwe: string | null;
    cwe_name: string | null;
    owasp: string | null;
  };
  title: string;
  severity: number;
  impact: string;
  remediation: string;
  evidence: string;
  source: string;
  cve: string | null;
  status: string;
  verifiable: boolean;
  /** Where this sits on the list of work, and why. */
  risk_score: number;
  risk_band: "URGENT" | "HIGH" | "MEDIUM" | "LOW";
  risk_reasons: string[];
  exploited_in_wild: boolean;
  under_attack: boolean;
  /** FIRST's probability that this CVE is exploited within 30 days. */
  epss_score: number | null;
  due_at: string | null;
  accepted_until: string | null;
  accepted_reason: string | null;
  details: Record<string, unknown> | null;
  first_seen_at: string;
  last_seen_at: string;
  fixed_at: string | null;
}

export interface RemediationGroup {
  key: string;
  action: string;
  remediation: string;
  findings: number;
  targets: string[];
  best_band: "URGENT" | "HIGH" | "MEDIUM" | "LOW";
  highest_risk: number;
  cves: string[];
  under_attack: boolean;
  exploited_in_wild: boolean;
  soonest_due: string | null;
  steps?: string[];
  snippets?: Record<string, string>;
  items?: { title: string; target: string }[];
}

export interface UnassessedAsset {
  kind: string;
  name: string;
  hostname: string | null;
  data_source_id: number | null;
  events?: number;
  last_seen: string | null;
  why: string;
}

export interface VulnPosture {
  open: number;
  by_band: Record<string, number>;
  under_attack: number;
  exploited_in_wild: number;
  epss_note: string | null;
  metrics: {
    open: number;
    overdue: number;
    fixed_in_period: number;
    median_days_to_fix: number | null;
    fixed_on_time_percent: number | null;
    devices_known: number;
    devices_assessed: number;
    coverage_percent: number | null;
    accepted: number;
    false_positives: number;
  };
}

export interface AuditEntry {
  id: number;
  action: string;
  target_type: string;
  target_id: string | null;
  actor: string;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface VulnScan {
  id: number;
  target_id: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  error: string | null;
  summary: {
    total?: number;
    new?: number;
    fixed?: number;
    by_severity?: Record<string, number>;
    examined?: Record<string, unknown>;
  } | null;
  /** What a scan still RUNNING is doing right now; null once finished. */
  progress?: {
    stage: string;
    label: string;
    at: number;
    counts: Record<string, number>;
  } | null;
}

export interface ReportType {
  type: string;
  title: string;
  audience: string;
  description: string;
}

export interface Report {
  type: string;
  title: string;
  description: string;
  organization: string;
  period: { name: string; start: string; end: string; label: string };
  generated_at: string;
  /** Only the summary report is written out in words. */
  narrative?: string[];
  data: Record<string, unknown>;
}

export interface User {
  id: number;
  email: string;
  organization_id: number;
  role: string;
  is_active: boolean;
}

export interface Alert {
  id: number;
  tenant_id: number;
  event_id: number | null;
  alert_type: string;
  source: string;
  source_alert_id: string | null;
  rule_name: string | null;
  title: string;
  description: string | null;
  severity: number;
  status: string;
  /** SEER's own reading of the alert. Advice for a person, not a decision. */
  ai_recommendation: AiReading | null;
  detected_at: string;
  created_at: string;
}

export interface AlertStats {
  total: number;
  open: number;
  acknowledged: number;
  resolved: number;
  closed: number;
  by_status: Record<string, number>;
  /** Keys "1".."5", always present and zero-filled. */
  by_severity: Record<string, number>;
  sources: number;
  /** Alerts per source, largest first. */
  by_source?: Record<string, number>;
}

/** Filters for the alert list, also used to open it from the Overview. */
export interface AlertFilters {
  status?: string;
  severity?: number;
  min_severity?: number;
  source?: string;
  limit?: number;
  offset?: number;
}

export interface AiReading {
  summary?: string;
  assessment?: string;
  confidence?: number;
  severity_assessment?: number;
  evidence?: string[];
  recommended_actions?: {
    action_type?: string;
    description?: string;
    rationale?: string;
  }[];
}

export interface IngestionSource {
  source_type: string;
  description: string;
  input_format: "json" | "text";
}

export interface SourceStatus {
  source: string;
  total_events: number;
  events_24h: number;
  last_event_at: string | null;
}

export interface IngestionKey {
  id: number;
  organization_id: number;
  name: string;
  provider: string;
  key_prefix: string;
  is_active: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface CreatedIngestionKey extends IngestionKey {
  api_key: string;
}

export interface Product {
  id: string;
  label: string;
  category: string;
  source_type: string;
}

export interface DataSource {
  id: number;
  name: string;
  product: string;
  product_label: string;
  category: string;
  source_type: string;
  hostname: string | null;
  location: string | null;
  key_prefix: string;
  key_active: boolean;
  created_at: string;
  events_received: number;
  last_event_at: string | null;
  last_event_summary: string | null;
  last_test_at: string | null;
  last_test_ip: string | null;
  last_seen_ip: string | null;
  ingest_path: string;
  // SEER agent only
  last_heartbeat_at?: string | null;
  agent_info?: AgentInfo | null;
  // How far SEER may act on this server by itself: "off" (watch only),
  // "practice" (shows what it would do but changes nothing) or "live".
  response_mode?: ResponseMode;
  inventory_at?: string | null;
  package_count?: number | null;
}

export type ResponseMode = "off" | "practice" | "live";

/** What the agent's response helper reported in its last heartbeat. */
export interface ResponseCapability {
  ready: boolean;
  active_blocks?: number;
  locked_accounts?: number;
  message?: string;
}

export interface AgentInfo {
  version?: string;
  hostname?: string | null;
  os?: string | null;
  kernel?: string | null;
  arch?: string | null;
  uptime_seconds?: number | null;
  watching?: { kind: string; path: string }[];
  unreadable?: string[];
  lines_sent?: number;
  last_error?: string | null;
  listeners?: { proto: string; address: string; port: number; user?: string | null; process?: string | null }[];
  attribution?: "full" | "partial" | null;
  telemetry_dropped?: number;
  sessions?: { user: string; tty?: string | null; remote_ip?: string | null; pid?: number | null; since?: number | null }[];
  coverage?: Record<string, string>;
  response?: ResponseCapability;
}

export interface CreatedDataSource extends DataSource {
  api_key: string;
}

export interface DetectionRule {
  id: number;
  name: string;
  rule_type: string;
  is_enabled: boolean;
}

export interface SecurityEvent {
  id: number;
  timestamp: string;
  source: string;
  event_type: string;
  severity: number;
  message: string | null;
  action: string | null;
  outcome: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  network_protocol: string | null;
  hostname: string | null;
  agent_id: string | null;
  agent_name: string | null;
  agent_ip: string | null;
  username: string | null;
  process_name: string | null;
  process_id: string | null;
  process_command_line: string | null;
  windows_event_id: string | null;
  logon_type: string | null;
  authentication_package: string | null;
  failure_reason: string | null;
  event_status: string | null;
  rule_id: string | null;
  rule_name: string | null;
  mitre_tactics: string[] | null;
  mitre_techniques: string[] | null;
  raw_data: Record<string, unknown> | null;
  event_metadata: Record<string, unknown> | null;
}

export interface EventFilters {
  q?: string;
  source?: string;
  event_type?: string;
  min_severity?: number;
  hours?: number;
  exclude_event_type?: string;
  limit?: number;
  offset?: number;
}

export interface EventFacets {
  sources: { value: string; count: number }[];
  event_types: { value: string; count: number }[];
}

export const api = {
  login(username: string, password: string) {
    const body = new URLSearchParams();

    body.set("username", username);
    body.set("password", password);

    return request<LoginResponse>("/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body,
    });
  },

  signupStatus() {
    return request<{ open: boolean; first_install: boolean }>("/auth/signup");
  },

  signup(organizationName: string, email: string, password: string) {
    return request<LoginResponse>("/auth/signup", {
      method: "POST",
      body: JSON.stringify({
        organization_name: organizationName,
        email,
        password,
      }),
    });
  },

  completeTwoFactorLogin(challenge: string, code: string) {
    return request<LoginResponse>("/auth/login/two-factor", {
      method: "POST",
      body: JSON.stringify({ challenge, code }),
    });
  },

  startTwoFactorSetup() {
    return request<{ secret: string; secret_for_typing: string; uri: string }>(
      "/auth/two-factor/setup",
      { method: "POST" },
    );
  },

  confirmTwoFactor(code: string) {
    return request<{ enabled: boolean; backup_codes: string[]; message: string }>(
      "/auth/two-factor/confirm",
      { method: "POST", body: JSON.stringify({ code }) },
    );
  },

  disableTwoFactor(password: string) {
    return request<{ enabled: boolean }>("/auth/two-factor/disable", {
      method: "POST",
      body: JSON.stringify({ password }),
    });
  },

  getMe() {
    return request<User>("/auth/me");
  },

  getAlerts() {
    return request<Alert[]>("/alerts/");
  },

  /** True totals counted in the database, for the dashboard metrics. */
  getAlertStats() {
    return request<AlertStats>("/alerts/stats");
  },

  getIngestionSources() {
    return request<IngestionSource[]>("/ingest/sources");
  },

  getSourceStatus() {
    return request<SourceStatus[]>("/ingest/status");
  },

  getIngestionKeys() {
    return request<IngestionKey[]>("/integrations/credentials");
  },

  createIngestionKey(name: string, provider: "seer" | "wazuh" = "seer") {
    return request<CreatedIngestionKey>("/integrations/credentials", {
      method: "POST",
      body: JSON.stringify({ name, provider }),
    });
  },

  revokeIngestionKey(id: number) {
    return request<IngestionKey>(`/integrations/credentials/${id}/revoke`, {
      method: "POST",
    });
  },

  /** One page of events plus the total number that match the filters. */
  /** One page of alerts plus the total number that match the filters. */
  async getAlertsPage(filters: AlertFilters) {
    const params = new URLSearchParams();

    Object.entries(filters).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        params.set(key, String(value));
      }
    });

    const headers = new Headers();

    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }

    const response = await fetch(`${API_BASE_URL}/alerts/?${params}`, { headers });

    if (!response.ok) {
      const error = await response.json().catch(() => null);
      throw new Error(
        typeof error?.detail === "string" ? error.detail : `Request failed (${response.status})`
      );
    }

    return {
      items: (await response.json()) as Alert[],
      total: Number(response.headers.get("X-Total-Count") ?? 0),
    };
  },

  deleteAlerts(ids: number[]) {
    return request<{ deleted: number; deleted_ids: number[]; kept: { id: number; reason: string }[] }>(
      "/alerts/delete",
      { method: "POST", body: JSON.stringify({ ids }) },
    );
  },

  deleteResolvedAlerts(olderThanDays: number) {
    return request<{ deleted: number; kept: number }>("/alerts/delete-resolved", {
      method: "POST",
      body: JSON.stringify({ older_than_days: olderThanDays }),
    });
  },

  async getEvents(filters: EventFilters) {
    const params = new URLSearchParams();

    Object.entries(filters).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        params.set(key, String(value));
      }
    });

    const headers = new Headers();

    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }

    const response = await fetch(`${API_BASE_URL}/events/?${params}`, { headers });

    if (!response.ok) {
      const error = await response.json().catch(() => null);
      throw new Error(
        typeof error?.detail === "string"
          ? error.detail
          : `Request failed (${response.status})`
      );
    }

    return {
      items: (await response.json()) as SecurityEvent[],
      total: Number(response.headers.get("X-Total-Count") ?? 0),
    };
  },

  getEvent(id: number) {
    return request<SecurityEvent>(`/events/${id}`);
  },

  getEventFacets(hours?: number) {
    return request<EventFacets>(`/events/facets${hours ? `?hours=${hours}` : ""}`);
  },

  getProducts() {
    return request<Product[]>("/data-sources/products");
  },

  getDataSources() {
    return request<DataSource[]>("/data-sources/");
  },

  getDataSource(id: number) {
    return request<DataSource>(`/data-sources/${id}`);
  },

  /** The latest events this device actually delivered. */
  getDataSourceEvents(id: number, limit = 5) {
    return request<SecurityEvent[]>(`/data-sources/${id}/events?limit=${limit}`);
  },

  addDataSource(body: {
    product: string;
    name: string;
    hostname?: string;
    location?: string;
  }) {
    return request<CreatedDataSource>("/data-sources/", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  rotateDataSourceKey(id: number) {
    return request<CreatedDataSource>(`/data-sources/${id}/rotate-key`, {
      method: "POST",
    });
  },

  /** Admin only: choose whether SEER may act on this server (off, practice, live). */
  setResponseMode(id: number, mode: ResponseMode) {
    return request<DataSource>(`/data-sources/${id}/response-mode`, {
      method: "PUT",
      body: JSON.stringify({ mode }),
    });
  },

  /** Removes the device entirely. Its events are kept; its key stops working. */
  deleteDataSource(id: number) {
    return request<void>(`/data-sources/${id}`, { method: "DELETE" });
  },

  revokeDataSource(id: number) {
    return request<DataSource>(`/data-sources/${id}/revoke`, { method: "POST" });
  },

  getDetectionRules() {
    return request<DetectionRule[]>("/detection-rules");
  },

  createDetectionRule(body: {
    name: string;
    rule_type: string;
    threshold: number;
    window_minutes: number;
    severity: number;
  }) {
    return request<DetectionRule>("/detection-rules", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  getReportTypes() {
    return request<ReportType[]>("/reports/types");
  },

  getReport(reportType: string, period: string) {
    return request<Report>(`/reports/${reportType}?period=${period}`);
  },

  /**
   * The CSV comes back as a file rather than JSON, and the endpoint needs
   * the bearer token, so it cannot be a plain link.
   */
  async downloadReportCsv(reportType: string, period: string) {
    const headers = new Headers();
    const token = getAccessToken();

    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }

    const response = await fetch(
      `${API_BASE_URL}/reports/${reportType}/export.csv?period=${period}`,
      { headers }
    );

    if (!response.ok) {
      const error = await response.json().catch(() => null);
      throw new Error(
        typeof error?.detail === "string"
          ? error.detail
          : "Could not export this report."
      );
    }

    const name =
      response.headers
        .get("content-disposition")
        ?.match(/filename="([^"]+)"/)?.[1] ?? `${reportType}.csv`;

    return { blob: await response.blob(), name };
  },

  getVulnTargets() {
    return request<VulnTarget[]>("/vulnerabilities/targets");
  },

  addVulnTarget(body: {
    kind: string;
    name: string;
    address?: string;
    data_source_id?: number;
    i_own_this: boolean;
    active_testing?: boolean;
  }) {
    return request<VulnTarget>("/vulnerabilities/targets", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  removeVulnTarget(id: number) {
    return request<void>(`/vulnerabilities/targets/${id}`, { method: "DELETE" });
  },

  scanVulnTarget(id: number, background = false) {
    return request<VulnScan>(
      `/vulnerabilities/targets/${id}/scan${background ? "?background=true" : ""}`,
      { method: "POST" },
    );
  },

  getEngineStatus() {
    return request<EngineStatus>("/vulnerabilities/engines");
  },

  getTemplateStatus() {
    return request<TemplateStatus>("/vulnerabilities/templates");
  },

  updateTemplates() {
    return request<{ started: boolean }>("/vulnerabilities/templates/update", { method: "POST" });
  },

  setActiveTesting(id: number, enabled: boolean) {
    return request<VulnTarget>(`/vulnerabilities/targets/${id}/active-testing`, {
      method: "PATCH",
      body: JSON.stringify({ enabled, i_own_this: true }),
    });
  },

  setWebLogin(id: number, login: WebLoginInput) {
    return request<VulnTarget>(`/vulnerabilities/targets/${id}/credentials`, {
      method: "PUT",
      body: JSON.stringify({ i_own_this: true, web_login: login }),
    });
  },

  setSshCredentials(id: number, ssh: SshCredsInput) {
    return request<VulnTarget>(`/vulnerabilities/targets/${id}/credentials`, {
      method: "PUT",
      body: JSON.stringify({ i_own_this: true, ssh }),
    });
  },

  clearCredentials(id: number, kind: "web_login" | "ssh") {
    return request<VulnTarget>(`/vulnerabilities/targets/${id}/credentials`, {
      method: "PUT",
      body: JSON.stringify(
        kind === "web_login" ? { clear_web_login: true } : { clear_ssh: true },
      ),
    });
  },

  getVulnScans() {
    return request<VulnScan[]>("/vulnerabilities/scans");
  },

  // Bring in a report another scanner produced (Nessus, Trivy, ZAP). The
  // file is all it needs: no key for that scanner and no route to it.
  // Read an application's own source for flaws. The archive stays on the
  // server so the same code can be re-checked after a fix.
  uploadCode(file: File, name: string, criticality = "normal") {
    const form = new FormData();
    form.append("file", file);
    form.append("name", name);
    form.append("criticality", criticality);
    form.append("i_own_this", "true");

    return request<{ target: VulnTarget; scan: VulnScan }>("/vulnerabilities/code", {
      method: "POST",
      body: form,
    });
  },

  importVulnReport(file: File, name: string, tool = "") {
    const form = new FormData();
    form.append("file", file);
    form.append("name", name);
    form.append("tool", tool);

    return request<{ tool: string; imported: number; summary: VulnScan["summary"] }>(
      "/vulnerabilities/import",
      { method: "POST", body: form },
    );
  },

  getVulnFindings(status = "OPEN") {
    return request<VulnFinding[]>(`/vulnerabilities/findings?status=${status}`);
  },

  acceptVulnFinding(id: number, reason: string) {
    return request<VulnFinding>(`/vulnerabilities/findings/${id}/accept`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  },

  getVulnPosture() {
    return request<VulnPosture>("/vulnerabilities/posture");
  },

  getHardeningGroups() {
    return request<RemediationGroup[]>("/vulnerabilities/hardening");
  },

  getRemediationGroups() {
    return request<RemediationGroup[]>("/vulnerabilities/remediation");
  },

  getUnassessedAssets() {
    return request<UnassessedAsset[]>("/vulnerabilities/unassessed");
  },

  markVulnFalsePositive(id: number, reason: string) {
    return request<VulnFinding>(`/vulnerabilities/findings/${id}/false-positive`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  },

  setVulnSchedule(
    id: number,
    body: { auto_scan: boolean; interval_hours: number; hour_utc: number | null },
  ) {
    return request<VulnTarget>(`/vulnerabilities/targets/${id}/schedule`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  getAuditTrail(days = 30) {
    return request<AuditEntry[]>(`/audit?days=${days}`);
  },
};
