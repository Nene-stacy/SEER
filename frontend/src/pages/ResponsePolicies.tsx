import { useCallback, useEffect, useMemo, useState } from "react";
import { Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";

import {
  soc,
  type IntegrationConfig,
  type ResponsePolicy,
  type SoarAction,
} from "../lib/soc";
import {
  Empty,
  ErrorBanner,
  Field,
  Modal,
  SuccessBanner,
} from "../components/ui";
import { errorText, readable, severityLabel } from "../lib/format";
import { confirmDialog } from "../components/Dialog";

const BLOCK_COMMANDS = ["!firewall-drop", "!host-deny", "!route-null", "!netsh.exe", "!route-null.exe", "!pf", "!ipfw", "!npf"];

function describeParameters(policy: ResponsePolicy, integrations: IntegrationConfig[]) {
  const p = policy.parameters ?? {};
  const parts: string[] = [];

  if (Array.isArray(p.agent_ids)) parts.push(`agents ${p.agent_ids.join(", ")}`);
  if (typeof p.command === "string") parts.push(p.command);
  if (typeof p.integration_config_id === "number") {
    const config = integrations.find((item) => item.id === p.integration_config_id);
    parts.push(`via ${config?.name ?? `integration #${p.integration_config_id}`}`);
  }
  if (typeof p.lookback_hours === "number") parts.push(`${p.lookback_hours} h lookback`);
  if (typeof p.message === "string") parts.push("custom message");

  return parts.join(" · ") || "Defaults";
}

export default function ResponsePoliciesPage({ isAdmin }: { isAdmin: boolean }) {
  const [policies, setPolicies] = useState<ResponsePolicy[]>([]);
  const [actions, setActions] = useState<SoarAction[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationConfig[]>([]);
  const [ruleNames, setRuleNames] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [policyRows, actionRows] = await Promise.all([soc.policies(), soc.actions()]);
      setPolicies(policyRows);
      setActions(actionRows);
    } catch (err) {
      setError(errorText(err, "Unable to load response policies."));
    } finally {
      setLoading(false);
    }

    // Helpful extras; the page still works without them.
    if (isAdmin) soc.integrations().then(setIntegrations).catch(() => setIntegrations([]));

    Promise.all([soc.rules().catch(() => []), soc.alerts().catch(() => [])]).then(([rules, alerts]) => {
      const names = new Set<string>(["repeated_failed_logins", "failed_logins_followed_by_success"]);
      rules.forEach((rule) => names.add(rule.name));
      alerts.forEach((alert) => alert.rule_name && names.add(alert.rule_name));
      setRuleNames([...names].sort());
    });
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load]);

  const definitions = useMemo(() => new Map(actions.map((a) => [a.name, a])), [actions]);

  async function update(policy: ResponsePolicy, body: Partial<ResponsePolicy>, message: string) {
    setError("");
    setSuccess("");

    try {
      await soc.updatePolicy(policy.id, body);
      setSuccess(message);
      await load();
    } catch (err) {
      setError(errorText(err, "The policy could not be updated."));
    }
  }

  async function remove(policy: ResponsePolicy) {
    if (
      !(await confirmDialog({
        title: "Delete this response policy?",
        message: `SEER will stop running "${readable(policy.action_name)}" automatically for "${policy.rule_name}" alerts.`,
        confirmLabel: "Delete policy",
        danger: true,
      }))
    ) {
      return;
    }

    try {
      await soc.deletePolicy(policy.id);
      setSuccess("Policy deleted.");
      await load();
    } catch (err) {
      setError(errorText(err, "The policy could not be deleted."));
    }
  }

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      <section className="panel ev-panel ui-explainer">
        <h4>How automated response works</h4>
        <ol>
          <li>A detection rule or data source raises an alert.</li>
          <li>Every <strong>enabled</strong> policy whose rule and minimum severity match creates a response request.</li>
          <li>
            <strong>Safe actions</strong> (create incident, investigate, notify) run immediately when
            <em> Run automatically</em> is on.
          </li>
          <li>
            <strong>Containment actions</strong> (block IP) always wait for an analyst in Response Management.
            SEER prepares the exact target, so approving is one click.
          </li>
        </ol>
      </section>

      <section className="panel ev-panel">
        <div className="ui-section-head">
          <h4>Policies ({policies.length})</h4>
          <div className="ui-inline">
            <button className="secondary-button" onClick={() => void load()} disabled={loading}>
              <RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh
            </button>
            {isAdmin && (
              <button className="primary-button" onClick={() => setCreating(true)}>
                <Plus size={15} /> New policy
              </button>
            )}
          </div>
        </div>

        {policies.length === 0 ? (
          <Empty
            icon={<ShieldCheck size={27} />}
            title="No automation yet"
            text='Start with "create incident" for all alerts, then add "block IP" for brute-force rules.'
          />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>When</th>
                  <th>Settings</th>
                  <th>Enabled</th>
                  <th>Run automatically</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {policies.map((policy) => {
                  const definition = definitions.get(policy.action_name);
                  const alwaysApproval = Boolean(definition?.requires_approval);

                  return (
                    <tr key={policy.id} className="ui-no-pointer">
                      <td className="alert-title-cell">
                        <strong>{readable(policy.action_name)}</strong>
                        <span>{definition?.description}</span>
                      </td>
                      <td className="alert-title-cell">
                        <strong>{policy.rule_name === "*" ? "Any rule" : policy.rule_name}</strong>
                        <span>{severityLabel(policy.minimum_severity)} severity or higher</span>
                      </td>
                      <td className="ui-wrap">{describeParameters(policy, integrations)}</td>
                      <td>
                        <input
                          type="checkbox"
                          checked={policy.enabled}
                          disabled={!isAdmin}
                          onChange={(e) => void update(policy, { enabled: e.target.checked }, e.target.checked ? "Policy enabled." : "Policy disabled.")}
                        />
                      </td>
                      <td>
                        {alwaysApproval ? (
                          <span className="ui-muted">Needs approval</span>
                        ) : (
                          <input
                            type="checkbox"
                            checked={policy.auto_execute}
                            disabled={!isAdmin}
                            onChange={(e) => void update(policy, { auto_execute: e.target.checked }, "Policy updated.")}
                          />
                        )}
                      </td>
                      <td>
                        {isAdmin && (
                          <button className="icon-button" title="Delete policy" onClick={() => void remove(policy)}>
                            <Trash2 size={15} />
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

      {creating && (
        <NewPolicyModal
          actions={actions.filter((a) => a.implemented)}
          integrations={integrations}
          ruleNames={ruleNames}
          onClose={() => setCreating(false)}
          onCreated={() => {
            setCreating(false);
            setSuccess("Policy created.");
            void load();
          }}
        />
      )}
    </div>
  );
}

function NewPolicyModal({
  actions,
  integrations,
  ruleNames,
  onClose,
  onCreated,
}: {
  actions: SoarAction[];
  integrations: IntegrationConfig[];
  ruleNames: string[];
  onClose: () => void;
  onCreated: () => void;
}) {
  const [action, setAction] = useState("create_incident");
  const [ruleName, setRuleName] = useState("*");
  const [minimumSeverity, setMinimumSeverity] = useState(3);
  const [enabled, setEnabled] = useState(true);
  const [autoExecute, setAutoExecute] = useState(true);
  const [agentIds, setAgentIds] = useState("");
  const [command, setCommand] = useState("!firewall-drop");
  const [integrationId, setIntegrationId] = useState("");
  const [lookback, setLookback] = useState(24);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const definition = actions.find((a) => a.name === action);
  const provider = action === "block_ip" ? "wazuh" : action === "notify" ? "webhook" : "";
  const providerConfigs = integrations.filter((item) => item.provider === provider && item.is_active);

  async function submit() {
    setBusy(true);
    setError("");

    const parameters: Record<string, unknown> = {};

    if (action === "block_ip") {
      const ids = agentIds.split(",").map((item) => item.trim()).filter(Boolean);
      if (ids.length) parameters.agent_ids = ids;
      parameters.command = command;
    }

    if ((action === "block_ip" || action === "notify") && integrationId) {
      parameters.integration_config_id = Number(integrationId);
    }

    if (action === "investigate" || action === "correlate") parameters.lookback_hours = lookback;

    try {
      await soc.createPolicy({
        action_name: action,
        rule_name: ruleName.trim() || "*",
        minimum_severity: minimumSeverity,
        enabled,
        auto_execute: definition?.requires_approval ? false : autoExecute,
        parameters,
      });
      onCreated();
    } catch (err) {
      setError(errorText(err, "The policy could not be created."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="New response policy"
      onClose={onClose}
      footer={
        <>
          <button className="secondary-button" onClick={onClose}>Cancel</button>
          <button className="primary-button" onClick={() => void submit()} disabled={busy}>
            {busy ? "Creating..." : "Create policy"}
          </button>
        </>
      }
    >
      <ErrorBanner message={error} />

      <Field label="Action">
        <select className="ui-select" value={action} onChange={(e) => setAction(e.target.value)}>
          {actions.map((item) => (
            <option key={item.name} value={item.name}>
              {readable(item.name)}{item.requires_approval ? " (needs approval)" : ""}
            </option>
          ))}
        </select>
      </Field>
      {definition && <p className="ui-muted">{definition.description}</p>}

      <Field label="Apply to alerts from rule" hint='"*" means every rule. Pick a suggestion or type a rule name.'>
        <input className="ui-input" list="seer-rule-names" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
        <datalist id="seer-rule-names">
          <option value="*" />
          {ruleNames.map((name) => <option key={name} value={name} />)}
        </datalist>
      </Field>

      <Field label="Minimum severity">
        <select className="ui-select" value={minimumSeverity} onChange={(e) => setMinimumSeverity(Number(e.target.value))}>
          {[1, 2, 3, 4, 5].map((level) => <option key={level} value={level}>{severityLabel(level)} ({level}) or higher</option>)}
        </select>
      </Field>

      {action === "block_ip" && (
        <>
          <Field label="Wazuh agents that enforce the block" hint='Comma-separated agent IDs such as 001,002, or "all". Empty: the agent that reported the alert.'>
            <input className="ui-input" value={agentIds} onChange={(e) => setAgentIds(e.target.value)} placeholder="001,002" />
          </Field>
          <Field label="Blocking method">
            <select className="ui-select" value={command} onChange={(e) => setCommand(e.target.value)}>
              {BLOCK_COMMANDS.map((item) => <option key={item}>{item}</option>)}
            </select>
          </Field>
        </>
      )}

      {provider && (
        <Field
          label={provider === "wazuh" ? "Wazuh manager" : "Notification webhook"}
          hint={providerConfigs.length === 0 ? "None configured yet: add one in Settings → Response integrations." : "Empty: use the only active one."}
        >
          <select className="ui-select" value={integrationId} onChange={(e) => setIntegrationId(e.target.value)}>
            <option value="">Automatic</option>
            {providerConfigs.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </Field>
      )}

      {(action === "investigate" || action === "correlate") && (
        <Field label="Look back">
          <select className="ui-select" value={lookback} onChange={(e) => setLookback(Number(e.target.value))}>
            <option value={1}>1 hour</option>
            <option value={24}>24 hours</option>
            <option value={72}>3 days</option>
            <option value={168}>7 days</option>
          </select>
        </Field>
      )}

      <label className="ui-check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
      </label>
      {definition?.requires_approval ? (
        <p className="ui-muted">This action changes systems, so every request waits for an analyst's approval.</p>
      ) : (
        <label className="ui-check">
          <input type="checkbox" checked={autoExecute} onChange={(e) => setAutoExecute(e.target.checked)} /> Run automatically (no approval)
        </label>
      )}
    </Modal>
  );
}
