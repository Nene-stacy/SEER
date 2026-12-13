import { useCallback, useEffect, useState } from "react";
import { Plus, Radar, RefreshCw, Server } from "lucide-react";

import { api, type AuditEntry } from "../lib/api";
import { soc, type DetectionRuleFull, type IntegrationConfig } from "../lib/soc";
import {
  Empty,
  ErrorBanner,
  Field,
  Modal,
  StatusBadge,
  SuccessBanner,
} from "../components/ui";
import { errorText, readable, severityLabel, timeAgo } from "../lib/format";
import NotificationRecipients from "../components/NotificationRecipients";
import { confirmDialog, askDialog } from "../components/Dialog";

const RULE_TYPES: Record<string, { label: string; help: string; threshold: number; window: number; thresholdLabel: string }> = {
  repeated_failed_logins: {
    label: "Brute force (repeated failed logins)",
    help: "Alerts when one IP fails to log in many times in a short window: SSH, RDP, Windows, web logins.",
    threshold: 5,
    window: 5,
    thresholdLabel: "Failed logins",
  },
  failed_logins_followed_by_success: {
    label: "Failed logins followed by a success",
    help: "Alerts when failures are followed by a successful login for the same user or IP: a possible compromised account.",
    threshold: 3,
    window: 10,
    thresholdLabel: "Failures before the success",
  },
  port_scan: {
    label: "Port scan",
    help: "Alerts when one IP touches many different ports, from firewall or Sysmon network events.",
    threshold: 15,
    window: 5,
    thresholdLabel: "Distinct ports",
  },
};

export default function SettingsPage({ isAdmin }: { isAdmin: boolean }) {
  const [rules, setRules] = useState<DetectionRuleFull[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationConfig[]>([]);
  const [modal, setModal] = useState<"" | "rule" | "integration">("");
  const [editing, setEditing] = useState<DetectionRuleFull | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [setup, setSetup] = useState<{ secret_for_typing: string; uri: string } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [twoFactorOn, setTwoFactorOn] = useState(false);

  const beginTwoFactor = async () => {
    setError("");

    try {
      setSetup(await api.startTwoFactorSetup());
    } catch (err) {
      setError(errorText(err, "Could not start the setup."));
    }
  };

  const confirmTwoFactor = async () => {
    setError("");

    try {
      const result = await api.confirmTwoFactor(totpCode);
      setBackupCodes(result.backup_codes);
      setTwoFactorOn(true);
      setSetup(null);
      setTotpCode("");
      setSuccess("Two-step sign-in is on.");
    } catch (err) {
      setError(errorText(err, "That code was not accepted."));
    }
  };

  const turnOffTwoFactor = async () => {
    const password = await askDialog({
      title: "Turn off two-step sign-in?",
      message: "Your account will be protected by your password alone. Confirm it's you first.",
      label: "Your password",
      inputType: "password",
      confirmLabel: "Turn off",
      danger: true,
    });

    if (!password) return;

    try {
      await api.disableTwoFactor(password);
      setTwoFactorOn(false);
      setBackupCodes([]);
      setSuccess("Two-step sign-in is off.");
    } catch (err) {
      setError(errorText(err, "Could not turn it off."));
    }
  };

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      setRules(await soc.rules());

      if (isAdmin) {
        setIntegrations(await soc.integrations());
        // Reading it is restricted to administrators, so a failure here
        // should not take the rest of the page down with it.
        setAudit(await api.getAuditTrail(30).catch(() => []));
      }
    } catch (err) {
      setError(errorText(err, "Unable to load settings."));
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

  async function test(config: IntegrationConfig) {
    setError("");
    setSuccess("");

    try {
      const result = await soc.testIntegration(config.id);
      if (result.success) setSuccess(`${config.name}: ${result.message}`);
      else setError(`${config.name}: ${result.message}`);
    } catch (err) {
      setError(errorText(err, "The test failed."));
    }
  }

  const hasOwnBruteForce = rules.some((rule) => rule.rule_type === "repeated_failed_logins");

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      <section className="panel ev-panel">
        <div className="ui-section-head">
          <div>
            <h4>Detection rules</h4>
            <p className="ui-muted">
              {hasOwnBruteForce
                ? "Your brute-force rules replace SEER's built-in one."
                : "SEER's built-in brute-force rule is active (5 failed logins in 5 minutes). Add your own to tune it."}
            </p>
          </div>
          <div className="ui-inline">
            <button className="secondary-button" onClick={() => void load()} disabled={loading}>
              <RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh
            </button>
            {isAdmin && (
              <button className="primary-button" onClick={() => { setEditing(null); setModal("rule"); }}>
                <Plus size={15} /> Add rule
              </button>
            )}
          </div>
        </div>

        {rules.length === 0 ? (
          <Empty icon={<Radar size={27} />} title="No custom rules" text="The built-in brute-force rule is running." />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Condition</th>
                  <th>Alert severity</th>
                  <th>Enabled</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => {
                  const type = RULE_TYPES[rule.rule_type];

                  return (
                    <tr key={rule.id} className="ui-no-pointer">
                      <td className="alert-title-cell">
                        <strong>{rule.name}</strong>
                        <span>{type?.label ?? readable(rule.rule_type)}</span>
                      </td>
                      <td>{rule.threshold} {type?.thresholdLabel.toLowerCase() ?? "events"} within {rule.window_minutes} min</td>
                      <td>{severityLabel(rule.severity)}</td>
                      <td>
                        <input
                          type="checkbox"
                          checked={rule.is_enabled}
                          disabled={!isAdmin}
                          onChange={(e) => void act(() => soc.updateRule(rule.id, { is_enabled: e.target.checked }), `${rule.name} ${e.target.checked ? "enabled" : "disabled"}.`)}
                        />
                      </td>
                      <td>
                        {isAdmin && (
                          <button className="text-button" onClick={() => { setEditing(rule); setModal("rule"); }}>
                            Edit
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <NotificationRecipients isAdmin={isAdmin} />

      {isAdmin && (
        <section className="panel ev-panel">
          <div className="ui-section-head">
            <div>
              <h4>Response integrations</h4>
              <p className="ui-muted">
                Where SEER carries out responses: Wazuh managers for blocking IPs on agents, and
                webhooks (Slack, Teams, Mattermost …) for notifications.
              </p>
            </div>
            <button className="primary-button" onClick={() => setModal("integration")}>
              <Plus size={15} /> Add integration
            </button>
          </div>

          {integrations.length === 0 ? (
            <Empty icon={<Server size={27} />} title="No response integrations" text="Block IP and notify policies need one of these." />
          ) : (
            <div className="table-scroll">
              <table className="alert-table ev-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Address</th>
                    <th>Status</th>
                    <th>Added</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {integrations.map((config) => (
                    <tr key={config.id} className="ui-no-pointer">
                      <td className="alert-title-cell">
                        <strong>{config.name}</strong>
                        <span>{config.username ? `User ${config.username}` : ""}{config.has_secret ? " · secret stored (encrypted)" : ""}</span>
                      </td>
                      <td>{config.provider === "wazuh" ? "Wazuh (block IP)" : "Webhook (notify)"}</td>
                      <td className="ev-network">{config.base_url}</td>
                      <td><StatusBadge status={config.is_active ? "ACTIVE" : "INACTIVE"} /></td>
                      <td className="date-cell">{timeAgo(config.created_at)}</td>
                      <td>
                        {config.is_active && (
                          <span className="ui-inline">
                            {config.provider === "wazuh" && (
                              <button className="text-button" onClick={() => void test(config)}>Test</button>
                            )}
                            <button
                              className="text-button ds-danger"
                              onClick={async () => {
                                if (
                                  await confirmDialog({
                                    title: `Deactivate ${config.name}?`,
                                    message: "Responses that use this integration will fail until it is turned back on.",
                                    confirmLabel: "Deactivate",
                                    danger: true,
                                  })
                                ) {
                                  void act(() => soc.deactivateIntegration(config.id), `${config.name} deactivated.`);
                                }
                              }}
                            >
                              Deactivate
                            </button>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section className="panel ev-panel">
        <div className="panel-heading">
          <div>
            <h2>Two-step sign-in</h2>
            <p>
              A second code from your phone, so a stolen password is not enough
              on its own. SEER is the account that can switch off your
              monitoring, so it is worth the extra step.
            </p>
          </div>
          {!setup && (
            <button
              type="button"
              className={twoFactorOn ? "secondary-button" : "primary-button"}
              onClick={twoFactorOn ? turnOffTwoFactor : beginTwoFactor}
            >
              {twoFactorOn ? "Turn off" : "Set up"}
            </button>
          )}
        </div>

        {setup && (
          <div className="totp-setup">
            <p>
              In your authenticator app — Google Authenticator, Microsoft
              Authenticator, 1Password, Authy, any of them — add an account and
              enter this key by hand:
            </p>
            <pre className="ds-code totp-secret">{setup.secret_for_typing}</pre>
            <p className="totp-hint">
              Then type the six-digit code it shows, to confirm it is set up.
              Nothing changes about signing in until you do.
            </p>
            <div className="totp-confirm">
              <input
                className="ui-input"
                value={totpCode}
                onChange={(event) => setTotpCode(event.target.value)}
                placeholder="123456"
                inputMode="numeric"
              />
              <button type="button" className="primary-button" onClick={confirmTwoFactor}>
                Confirm
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  setSetup(null);
                  setTotpCode("");
                }}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {backupCodes.length > 0 && (
          <div className="totp-backup">
            <h3>Save these backup codes now</h3>
            <p>
              Each one signs you in once if you cannot reach your phone. They
              cannot be shown again — SEER keeps only their hashes.
            </p>
            <pre className="ds-code">{backupCodes.join("\n")}</pre>
          </div>
        )}
      </section>

      {isAdmin && (
        <section className="panel ev-panel">
          <div className="panel-heading">
            <div>
              <h2>Activity log</h2>
              <p>
                Who changed what in SEER over the last 30 days. Kept so that
                "when was that turned off, and by whom" has an answer.
              </p>
            </div>
          </div>

          {audit.length === 0 ? (
            <p className="report-empty">Nothing recorded in the last 30 days.</p>
          ) : (
            <div className="audit-scroll">
              <table className="report-table">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Who</th>
                    <th>Did what</th>
                    <th>To</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.slice(0, 60).map((entry) => (
                    <tr key={entry.id}>
                      <td>{new Date(entry.created_at).toLocaleString()}</td>
                      <td>{entry.actor}</td>
                      <td>{entry.action.toLowerCase().replace(/_/g, " ")}</td>
                      <td>
                        {entry.target_type}
                        {entry.target_id ? ` ${entry.target_id}` : ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section className="panel ev-panel ui-explainer">
        <h4>Safety settings (server)</h4>
        <p className="ui-muted">
          These are set in SEER's <code>.env</code> file and apply to every organization on this server.
        </p>
        <ul>
          <li><code>SEER_PROTECTED_NETWORKS</code>: IPs and ranges SEER must never block, such as gateways, DNS servers and SOC workstations.</li>
          <li><code>INTEGRATION_ENCRYPTION_KEY</code>: encrypts the integration passwords above.</li>
          <li><code>SEER_ALLOW_LOOPBACK_INTEGRATIONS</code>: only for labs where Wazuh runs on the SEER server itself.</li>
        </ul>
      </section>

      {modal === "rule" && (
        <RuleModal
          rule={editing}
          onClose={() => setModal("")}
          onSaved={(message) => {
            setModal("");
            setSuccess(message);
            void load();
          }}
        />
      )}

      {modal === "integration" && (
        <IntegrationModal
          onClose={() => setModal("")}
          onSaved={(message) => {
            setModal("");
            setSuccess(message);
            void load();
          }}
        />
      )}
    </div>
  );
}

function RuleModal({
  rule,
  onClose,
  onSaved,
}: {
  rule: DetectionRuleFull | null;
  onClose: () => void;
  onSaved: (message: string) => void;
}) {
  const [type, setType] = useState(rule?.rule_type ?? "repeated_failed_logins");
  const preset = RULE_TYPES[type];
  const [name, setName] = useState(rule?.name ?? preset.label);
  const [threshold, setThreshold] = useState(rule?.threshold ?? preset.threshold);
  const [windowMinutes, setWindowMinutes] = useState(rule?.window_minutes ?? preset.window);
  const [severity, setSeverity] = useState(rule?.severity ?? 4);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  function changeType(next: string) {
    setType(next);
    setName(RULE_TYPES[next].label);
    setThreshold(RULE_TYPES[next].threshold);
    setWindowMinutes(RULE_TYPES[next].window);
  }

  async function submit() {
    setBusy(true);
    setError("");

    try {
      if (rule) {
        await soc.updateRule(rule.id, { name, threshold, window_minutes: windowMinutes, severity });
        onSaved(`${name} updated.`);
      } else {
        await soc.createRule({ name, rule_type: type, threshold, window_minutes: windowMinutes, severity, is_enabled: true });
        onSaved(`${name} added.`);
      }
    } catch (err) {
      setError(errorText(err, "The rule could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={rule ? "Edit detection rule" : "Add detection rule"}
      onClose={onClose}
      footer={
        <>
          <button className="secondary-button" onClick={onClose}>Cancel</button>
          <button className="primary-button" onClick={() => void submit()} disabled={busy || !name.trim()}>
            {busy ? "Saving..." : "Save rule"}
          </button>
        </>
      }
    >
      <ErrorBanner message={error} />
      {!rule && (
        <Field label="What to detect">
          <select className="ui-select" value={type} onChange={(e) => changeType(e.target.value)}>
            {Object.entries(RULE_TYPES).map(([key, item]) => <option key={key} value={key}>{item.label}</option>)}
          </select>
        </Field>
      )}
      <p className="ui-muted">{preset.help}</p>
      <Field label="Rule name" hint="Shown on alerts; response policies can target it by this name.">
        <input className="ui-input" value={name} onChange={(e) => setName(e.target.value)} maxLength={150} />
      </Field>
      <div className="ui-grid-2">
        <Field label={preset.thresholdLabel}>
          <input className="ui-input" type="number" min={1} max={1000} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} />
        </Field>
        <Field label="Within (minutes)">
          <input className="ui-input" type="number" min={1} max={1440} value={windowMinutes} onChange={(e) => setWindowMinutes(Number(e.target.value))} />
        </Field>
      </div>
      <Field label="Alert severity">
        <select className="ui-select" value={severity} onChange={(e) => setSeverity(Number(e.target.value))}>
          {[1, 2, 3, 4, 5].map((level) => <option key={level} value={level}>{severityLabel(level)}</option>)}
        </select>
      </Field>
    </Modal>
  );
}

function IntegrationModal({
  onClose,
  onSaved,
}: {
  onClose: () => void;
  onSaved: (message: string) => void;
}) {
  const [provider, setProvider] = useState("wazuh");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [username, setUsername] = useState("");
  const [secret, setSecret] = useState("");
  const [verifyTls, setVerifyTls] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit() {
    setBusy(true);
    setError("");

    try {
      await soc.createIntegration({
        provider,
        name: name.trim(),
        base_url: baseUrl.trim(),
        username: username.trim() || undefined,
        secret: secret || undefined,
        verify_tls: verifyTls,
      });
      onSaved(`${name} added.${provider === "wazuh" ? " Use Test to check the connection." : ""}`);
    } catch (err) {
      setError(errorText(err, "The integration could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Add response integration"
      onClose={onClose}
      footer={
        <>
          <button className="secondary-button" onClick={onClose}>Cancel</button>
          <button className="primary-button" onClick={() => void submit()} disabled={busy || !name.trim() || !baseUrl.trim()}>
            {busy ? "Saving..." : "Save"}
          </button>
        </>
      }
    >
      <ErrorBanner message={error} />
      <Field label="Type">
        <select className="ui-select" value={provider} onChange={(e) => setProvider(e.target.value)}>
          <option value="wazuh">Wazuh manager (block IPs on agents)</option>
          <option value="webhook">Webhook (notifications)</option>
        </select>
      </Field>
      <Field label="Name">
        <input className="ui-input" value={name} onChange={(e) => setName(e.target.value)} placeholder={provider === "wazuh" ? "HQ Wazuh manager" : "SOC Slack channel"} />
      </Field>
      <Field
        label={provider === "wazuh" ? "Wazuh API address" : "Webhook URL"}
        hint={provider === "wazuh" ? "Usually https://<manager-ip>:55000" : "e.g. your Slack or Mattermost incoming-webhook URL"}
      >
        <input className="ui-input" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder={provider === "wazuh" ? "https://10.0.0.20:55000" : "https://hooks.slack.com/services/..."} />
      </Field>
      {provider === "wazuh" ? (
        <>
          <Field label="API username" hint="Create a dedicated Wazuh API user that can only run active responses.">
            <input className="ui-input" value={username} onChange={(e) => setUsername(e.target.value)} />
          </Field>
          <Field label="API password" hint="Stored encrypted; never shown again.">
            <input className="ui-input" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} />
          </Field>
        </>
      ) : (
        <Field label="Bearer token (optional)" hint="Only if your webhook requires one. Stored encrypted.">
          <input className="ui-input" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} />
        </Field>
      )}
      <label className="ui-check">
        <input type="checkbox" checked={verifyTls} onChange={(e) => setVerifyTls(e.target.checked)} /> Verify the TLS certificate
      </label>
      {!verifyTls && <p className="ui-warning-text">Only turn this off in a lab with a self-signed certificate.</p>}
    </Modal>
  );
}
