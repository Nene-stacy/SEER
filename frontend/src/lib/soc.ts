/**
 * API client for SEER's SOC workflows: alerts, incidents,
 * investigations, responses, policies, users and settings.
 */

import { request, type Alert, type DetectionRule } from "./api";

// ---------------------------------------------------------
// Types
// ---------------------------------------------------------

export interface Organization {
  id: number;
  name: string;
  slug: string;
}

export interface UserSummary {
  id: number;
  email: string;
  organization_id: number;
  role: string;
  is_active: boolean;
}

export interface InvestigationNote {
  id: number;
  alert_id: number;
  author_user_id: number;
  note: string;
  created_at: string;
}

export interface AIAnalysis {
  alert_id: number;
  alert_category: string;
  model: string;
  analyzed_at: string;
  analysis: {
    summary: string;
    assessment: string;
    confidence: number;
    severity_assessment: number;
    evidence: string[];
    recommended_actions: {
      action_type: string;
      description: string;
      rationale: string;
      risk_level: string;
    }[];
    limitations: string[];
  };
}

export interface CorrelatedEvent {
  event_id: number;
  timestamp: string | null;
  source: string;
  event_type: string;
  severity: number;
  source_ip: string | null;
  username: string | null;
  hostname: string | null;
  message: string | null;
}

export interface CorrelatedAlert {
  alert_id: number;
  title: string;
  severity: number;
  status: string;
  detected_at: string | null;
}

export interface InvestigationResult {
  alert_id: number;
  investigation_status: string;
  lookback_hours: number;
  correlation: {
    indicators: Record<string, string | null>;
    related_event_count: number;
    related_alert_count: number;
    related_events: CorrelatedEvent[];
    related_alerts: CorrelatedAlert[];
    limitations: string[];
  };
  next_steps: string[];
  limitations: string[];
}

export interface Incident {
  id: number;
  title: string;
  description: string;
  severity: number; // 0-10
  priority: string;
  status: string;
  assigned_to: number | null;
  created_by: number | null;
  alert_ids: number[];
  alert_count: number;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  closed_at: string | null;
  resolution: string | null;
  resolution_notes: string | null;
}

export interface TimelineEntry {
  at: string;
  kind: "activity" | "response";
  action: string;
  actor: string;
  details: Record<string, unknown>;
}

export interface ResponseAction {
  id: number;
  alert_id: number;
  incident_id: number | null;
  action_name: string;
  source: string;
  status: string;
  parameters: Record<string, unknown>;
  requested_by: number | null;
  approved_by: number | null;
  execution_result: Record<string, unknown> | null;
  error_message: string | null;
  requested_at: string;
  approved_at: string | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface ResponsePolicy {
  id: number;
  action_name: string;
  rule_name: string;
  enabled: boolean;
  auto_execute: boolean;
  minimum_severity: number;
  parameters: Record<string, unknown>;
  requires_human_approval: boolean;
}

export interface NotificationRecipient {
  id: number;
  name: string;
  email: string | null;
  /** International format, e.g. +2348012345678. */
  phone: string | null;
  /** 3 is Medium. Raising it to 4 means High and Critical only. */
  minimum_severity: number;
  on_alert: boolean;
  on_approval: boolean;
  enabled: boolean;
}

/** What this SEER server can actually send, so the UI can say when it cannot. */
export interface NotificationStatus {
  email_configured: boolean;
  sms_configured: boolean;
  sms_provider: string;
  minimum_severity: number;
  max_messages_per_hour: number;
  public_url_set: boolean;
}

export interface NotificationDelivery {
  id: number;
  recipient_id: number;
  kind: string;
  channel: string;
  alert_id: number | null;
  status: string;
  error: string | null;
  created_at: string;
}

export interface PlaybookStep {
  action: string;
  parameters: Record<string, unknown>;
  continue_on_failure: boolean;
  /** Runs without waiting for approval. Only allowed for reversible actions. */
  auto_execute: boolean;
}

export interface FrameworkRef {
  id: string;
  name: string;
}

/** What a playbook answers: MITRE ATT&CK tactics and techniques, OWASP Top 10 categories. */
export interface Frameworks {
  tactics: string[];
  mitre: FrameworkRef[];
  owasp: FrameworkRef[];
}

export interface Playbook {
  id: number;
  name: string;
  description: string;
  rule_name: string;
  /** Extra rules ("persistence:*") and ATT&CK techniques ("T1547") it answers. */
  match_rules?: string[];
  match_techniques?: string[];
  frameworks?: Frameworks;
  /** Set for SEER's built-in playbooks. */
  library_key?: string | null;
  built_in?: boolean;
  minimum_severity: number;
  enabled: boolean;
  steps: PlaybookStep[];
  /** Minutes to watch the attacker afterwards. Zero skips the check. */
  verify_minutes: number;
}

export interface LibraryPlaybook {
  key: string;
  name: string;
  description: string;
  minimum_severity: number;
  match_rules: string[];
  match_techniques: string[];
  frameworks: Frameworks;
  steps: PlaybookStep[];
  installed: boolean;
  playbook_id: number | null;
  enabled: boolean;
  /** An administrator edited it. */
  changed: boolean;
}

export interface PlaybookRun {
  id: number;
  playbook_id: number;
  alert_id: number;
  status: string;
  step_index: number;
  step_results: {
    step: number;
    action: string;
    status: string;
    response_action_id?: number;
    error?: string | null;
  }[];
  subject_kind: string | null;
  subject_value: string | null;
  verify_after: string | null;
  outcome: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface PlaybookAction {
  name: string;
  description: string;
  category: string;
  requires_approval: boolean;
  destructive: boolean;
  can_run_unattended: boolean;
}

export interface SoarAction {
  name: string;
  description: string;
  category: string;
  requires_approval: boolean;
  destructive: boolean;
  implemented: boolean;
}

export interface DetectionRuleFull extends DetectionRule {
  threshold: number;
  window_minutes: number;
  severity: number;
}

export interface IntegrationConfig {
  id: number;
  provider: string;
  name: string;
  base_url: string;
  username: string | null;
  has_secret: boolean;
  verify_tls: boolean;
  is_active: boolean;
  created_at: string;
}

const json = (body: unknown) => ({
  body: JSON.stringify(body),
});

// ---------------------------------------------------------
// Calls
// ---------------------------------------------------------

export const soc = {
  organization: () => request<Organization>("/organization"),

  // Alerts
  alerts: (status?: string) =>
    request<Alert[]>(`/alerts/?limit=100${status ? `&status=${status}` : ""}`),
  alert: (id: number) => request<Alert>(`/alerts/${id}`),
  setAlertStatus: (id: number, status: string) =>
    request<Alert>(`/alerts/${id}/status`, { method: "PATCH", ...json({ status }) }),
  notes: (id: number) => request<InvestigationNote[]>(`/alerts/${id}/notes`),
  addNote: (id: number, note: string) =>
    request<InvestigationNote>(`/alerts/${id}/notes`, { method: "POST", ...json({ note }) }),
  analyze: (id: number) =>
    request<AIAnalysis>(`/ai/alerts/${id}/analyze`, { method: "POST" }),
  investigate: (id: number, lookbackHours = 24) =>
    request<InvestigationResult>(
      `/investigations/alerts/${id}?lookback_hours=${lookbackHours}`,
      { method: "POST" }
    ),

  // Incidents
  incidents: (status?: string) =>
    request<Incident[]>(`/incidents?limit=100${status ? `&status=${status}` : ""}`),
  incident: (id: number) => request<Incident>(`/incidents/${id}`),
  createIncident: (body: {
    title: string;
    description: string;
    severity: number;
    priority: string;
    alert_ids: number[];
    assigned_to?: number | null;
  }) => request<Incident>("/incidents", { method: "POST", ...json(body) }),
  updateIncident: (id: number, body: Partial<Pick<Incident, "title" | "description" | "severity" | "priority">>) =>
    request<Incident>(`/incidents/${id}`, { method: "PATCH", ...json(body) }),
  setIncidentStatus: (
    id: number,
    body: { status: string; resolution?: string | null; resolution_notes?: string | null }
  ) => request<Incident>(`/incidents/${id}/status`, { method: "POST", ...json(body) }),
  assignIncident: (id: number, assignedTo: number | null) =>
    request<Incident>(`/incidents/${id}/assign`, {
      method: "POST",
      ...json({ assigned_to: assignedTo }),
    }),
  attachAlert: (id: number, alertId: number) =>
    request<Incident>(`/incidents/${id}/alerts/${alertId}`, { method: "POST" }),
  detachAlert: (id: number, alertId: number) =>
    request<Incident>(`/incidents/${id}/alerts/${alertId}`, { method: "DELETE" }),
  timeline: (id: number) => request<TimelineEntry[]>(`/incidents/${id}/timeline`),

  // Responses
  responses: (filters: { status?: string; alert_id?: number; incident_id?: number } = {}) => {
    const params = new URLSearchParams({ limit: "100" });
    Object.entries(filters).forEach(([key, value]) => {
      if (value !== undefined && value !== "") params.set(key, String(value));
    });
    return request<ResponseAction[]>(`/responses/?${params}`);
  },
  requestResponse: (body: {
    alert_id: number;
    incident_id?: number | null;
    action_name: string;
    parameters: Record<string, unknown>;
  }) => request<ResponseAction>("/responses/", { method: "POST", ...json(body) }),
  decide: (id: number, decision: "APPROVED" | "REJECTED", comments: string) =>
    request<ResponseAction>(`/responses/${id}/decision`, {
      method: "POST",
      ...json({ decision, comments: comments || null, execute_now: true }),
    }),
  execute: (id: number) =>
    request<ResponseAction>(`/responses/${id}/execute`, { method: "POST" }),
  // Lift a block or account lock before its timer ends.
  undo: (id: number) =>
    request<ResponseAction>(`/responses/${id}/undo`, { method: "POST" }),
  actions: () => request<SoarAction[]>("/investigations/actions"),

  // Policies
  policies: () => request<ResponsePolicy[]>("/response-policies/"),
  createPolicy: (body: Omit<ResponsePolicy, "id" | "requires_human_approval">) =>
    request<ResponsePolicy>("/response-policies/", { method: "POST", ...json(body) }),
  updatePolicy: (id: number, body: Partial<Omit<ResponsePolicy, "id">>) =>
    request<ResponsePolicy>(`/response-policies/${id}`, { method: "PATCH", ...json(body) }),
  deletePolicy: (id: number) =>
    request<void>(`/response-policies/${id}`, { method: "DELETE" }),

  // Ask the local model to read an alert again, for when it was not
  // running when the alert was raised.
  explainAlert: (id: number) =>
    request<Alert>(`/alerts/${id}/explain`, { method: "POST" }),

  // Accounts: inviting people and recovering a password. The three
  // unauthenticated calls are used before anyone can sign in.
  inviteUser: (body: { email: string; role: string }) =>
    request<{
      user_id: number;
      email_sent: boolean;
      invite_link?: string;
      detail: string;
    }>("/users/invite", { method: "POST", ...json(body) }),

  forgotPassword: (email: string) =>
    request<void>("/auth/forgot-password", { method: "POST", ...json({ email }) }),

  acceptInvite: (token: string, password: string) =>
    request<{ detail: string }>("/auth/accept-invite", {
      method: "POST",
      ...json({ token, password }),
    }),

  resetPassword: (token: string, password: string) =>
    request<{ detail: string }>("/auth/reset-password", {
      method: "POST",
      ...json({ token, password }),
    }),

  // Notifications: who SEER tells, and whether it can reach them
  notificationStatus: () => request<NotificationStatus>("/notifications/status"),
  recipients: () => request<NotificationRecipient[]>("/notifications/recipients"),
  createRecipient: (body: Omit<NotificationRecipient, "id">) =>
    request<NotificationRecipient>("/notifications/recipients", {
      method: "POST",
      ...json(body),
    }),
  updateRecipient: (id: number, body: Partial<Omit<NotificationRecipient, "id">>) =>
    request<NotificationRecipient>(`/notifications/recipients/${id}`, {
      method: "PUT",
      ...json(body),
    }),
  deleteRecipient: (id: number) =>
    request<void>(`/notifications/recipients/${id}`, { method: "DELETE" }),
  testRecipient: (id: number) =>
    request<{ results: Record<string, string> }>(
      `/notifications/recipients/${id}/test`,
      { method: "POST" }
    ),
  deliveries: () => request<NotificationDelivery[]>("/notifications/deliveries"),

  // Playbooks: ordered steps, then a check that the attack stopped
  playbooks: () => request<Playbook[]>("/playbooks"),
  playbookActions: () => request<PlaybookAction[]>("/playbooks/actions"),
  playbookRuns: (params?: { status?: string; alert_id?: number }) => {
    const query = new URLSearchParams();
    if (params?.status) query.set("status", params.status);
    if (params?.alert_id !== undefined) query.set("alert_id", String(params.alert_id));
    const suffix = query.toString() ? `?${query}` : "";
    return request<PlaybookRun[]>(`/playbooks/runs${suffix}`);
  },
  createPlaybook: (body: Omit<Playbook, "id">) =>
    request<Playbook>("/playbooks", { method: "POST", ...json(body) }),
  updatePlaybook: (id: number, body: Partial<Omit<Playbook, "id">>) =>
    request<Playbook>(`/playbooks/${id}`, { method: "PUT", ...json(body) }),
  deletePlaybook: (id: number) =>
    request<void>(`/playbooks/${id}`, { method: "DELETE" }),
  playbookLibrary: () => request<LibraryPlaybook[]>("/playbooks/library"),
  addFromLibrary: (key: string) =>
    request<Playbook>(`/playbooks/library/${encodeURIComponent(key)}`, { method: "POST" }),
  restorePlaybookDefault: (id: number) =>
    request<Playbook>(`/playbooks/${id}/restore-default`, { method: "POST" }),

  // Users
  users: () => request<UserSummary[]>("/users/"),
  assignableUsers: () => request<UserSummary[]>("/users/assignable"),
  createUser: (body: { email: string; password: string; role: string }) =>
    request<UserSummary>("/users/", { method: "POST", ...json(body) }),
  setUserRole: (id: number, role: string) =>
    request<UserSummary>(`/users/${id}/role`, { method: "PATCH", ...json({ role }) }),
  resetLink: (id: number) =>
    request<{ email_sent: boolean; reset_link?: string; detail: string }>(`/users/${id}/reset-link`, {
      method: "POST",
    }),
  removeUser: (id: number) =>
    request<{ removed: boolean; outcome: "deleted" | "removed"; detail: string }>(`/users/${id}`, {
      method: "DELETE",
    }),
  deactivateUser: (id: number) =>
    request<UserSummary>(`/users/${id}/deactivate`, { method: "PATCH" }),
  reactivateUser: (id: number) =>
    request<UserSummary>(`/users/${id}/reactivate`, { method: "PATCH" }),

  // Detection rules
  rules: () => request<DetectionRuleFull[]>("/detection-rules"),
  createRule: (body: Omit<DetectionRuleFull, "id" | "is_enabled"> & { is_enabled?: boolean }) =>
    request<DetectionRuleFull>("/detection-rules", { method: "POST", ...json(body) }),
  updateRule: (id: number, body: Partial<Omit<DetectionRuleFull, "id" | "rule_type">>) =>
    request<DetectionRuleFull>(`/detection-rules/${id}`, { method: "PATCH", ...json(body) }),

  // Response integrations (where SEER sends containment actions)
  integrations: () => request<IntegrationConfig[]>("/integrations/configs/"),
  createIntegration: (body: {
    provider: string;
    name: string;
    base_url: string;
    username?: string;
    secret?: string;
    verify_tls: boolean;
  }) => request<IntegrationConfig>("/integrations/configs/", { method: "POST", ...json(body) }),
  testIntegration: (id: number) =>
    request<{ success: boolean; message: string }>(`/integrations/configs/${id}/test`, {
      method: "POST",
    }),
  deactivateIntegration: (id: number) =>
    request<IntegrationConfig>(`/integrations/configs/${id}`, { method: "DELETE" }),
};
