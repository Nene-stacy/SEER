import { useCallback, useEffect, useState } from "react";
import { ListOrdered, Plus, RefreshCw, RotateCcw, ShieldCheck, Trash2 } from "lucide-react";

import {
  soc,
  type Frameworks,
  type LibraryPlaybook,
  type Playbook,
  type PlaybookAction,
  type PlaybookRun,
  type PlaybookStep,
} from "../lib/soc";
import { Empty, ErrorBanner, Field, Modal, SuccessBanner } from "../components/ui";
import { errorText, readable, severityLabel } from "../lib/format";

// What each run status means, in words an analyst can act on. CONTINUED is
// the one that matters: the steps ran and the attacker kept going.
const RUN_STATUS: Record<string, { label: string; tone: string }> = {
  RUNNING: { label: "Running", tone: "neutral" },
  WAITING_APPROVAL: { label: "Waiting for approval", tone: "warn" },
  VERIFYING: { label: "Checking whether it stopped", tone: "neutral" },
  STOPPED: { label: "Attack stopped", tone: "good" },
  CONTINUED: { label: "Still going", tone: "bad" },
  FAILED: { label: "A step failed", tone: "bad" },
  CANCELLED: { label: "Cancelled", tone: "neutral" },
};

// ATT&CK pages live at /techniques/T1003/001/ for sub-technique T1003.001.
function attackLink(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

const OWASP_LINK = "https://owasp.org/Top10/2025/";

function FrameworkTags({ frameworks }: { frameworks?: Frameworks }) {
  if (!frameworks) return null;
  const { tactics = [], mitre = [], owasp = [] } = frameworks;
  if (!tactics.length && !mitre.length && !owasp.length) return null;

  return (
    <div className="playbook-frameworks">
      {tactics.length > 0 && (
        <p className="ui-muted">
          <strong>ATT&amp;CK tactics:</strong> {tactics.join(", ")}
        </p>
      )}
      <div className="ui-inline playbook-tags">
        {mitre.map((item) => (
          <a
            key={item.id}
            className="pill pill-neutral"
            href={attackLink(item.id)}
            target="_blank"
            rel="noreferrer"
            title={item.name}
          >
            {item.id} {item.name}
          </a>
        ))}
        {owasp.map((item) => (
          <a
            key={item.id}
            className="pill pill-warn"
            href={OWASP_LINK}
            target="_blank"
            rel="noreferrer"
            title={`OWASP Top 10:2025 ${item.id}`}
          >
            OWASP {item.id} {item.name}
          </a>
        ))}
      </div>
    </div>
  );
}

// What alerts a playbook answers, in one line.
function answers(playbook: Playbook): string {
  const rules = playbook.match_rules ?? [];
  const techniques = playbook.match_techniques ?? [];

  if (!rules.length && !techniques.length) {
    return playbook.rule_name === "*" ? "Any rule no other playbook answers" : readable(playbook.rule_name);
  }

  const parts: string[] = [];
  if (rules.length) {
    const shown = rules.slice(0, 3).map(readable).join(", ");
    parts.push(rules.length > 3 ? `${shown} and ${rules.length - 3} more` : shown);
  }
  if (techniques.length) parts.push(`ATT&CK ${techniques.join(", ")}`);
  return parts.join(" · ");
}

const EMPTY_STEP: PlaybookStep = {
  action: "",
  parameters: {},
  continue_on_failure: false,
  auto_execute: false,
};

export default function PlaybooksPage({ isAdmin }: { isAdmin: boolean }) {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [actions, setActions] = useState<PlaybookAction[]>([]);
  const [library, setLibrary] = useState<LibraryPlaybook[]>([]);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [draft, setDraft] = useState({
    name: "",
    description: "",
    rule_name: "*",
    minimum_severity: 4,
    verify_minutes: 10,
    steps: [EMPTY_STEP],
  });

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [list, runList, actionList, libraryList] = await Promise.all([
        soc.playbooks(),
        soc.playbookRuns(),
        soc.playbookActions(),
        soc.playbookLibrary(),
      ]);
      // SEER's own playbooks first, then the organization's.
      setPlaybooks(
        [...list].sort(
          (a, b) => Number(Boolean(b.built_in)) - Number(Boolean(a.built_in)) || a.name.localeCompare(b.name)
        )
      );
      setRuns(runList);
      setActions(actionList);
      setLibrary(libraryList);
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    setError("");

    try {
      await soc.createPlaybook({
        ...draft,
        enabled: false,
        steps: draft.steps.filter((step) => step.action),
      });
      setCreating(false);
      setDraft({
        name: "",
        description: "",
        rule_name: "*",
        minimum_severity: 4,
        verify_minutes: 10,
        steps: [EMPTY_STEP],
      });
      setSuccess("Playbook created. It stays off until you enable it.");
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function toggle(playbook: Playbook) {
    setError("");

    // Turning a playbook on means SEER may act on real alerts, so confirm it.
    if (
      !playbook.enabled &&
      !window.confirm(
        `Enable "${playbook.name}"? SEER will run these ${playbook.steps.length} ` +
          "step(s) on matching alerts from now on."
      )
    ) {
      return;
    }

    try {
      await soc.updatePlaybook(playbook.id, { enabled: !playbook.enabled });
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function remove(playbook: Playbook) {
    if (!window.confirm(`Delete "${playbook.name}"?`)) return;

    try {
      await soc.deletePlaybook(playbook.id);
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function restoreDefault(playbook: Playbook) {
    if (!window.confirm(`Put "${playbook.name}" back the way SEER ships it? Your changes to it are lost.`)) return;
    setError("");

    try {
      await soc.restorePlaybookDefault(playbook.id);
      setSuccess(`"${playbook.name}" is back to SEER's version.`);
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function addBack(entry: LibraryPlaybook) {
    setError("");

    try {
      await soc.addFromLibrary(entry.key);
      setSuccess(`"${entry.name}" is back and switched on.`);
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  const changed = new Set(library.filter((entry) => entry.changed).map((entry) => entry.playbook_id));
  const removed = library.filter((entry) => !entry.installed);

  function setStep(index: number, changes: Partial<PlaybookStep>) {
    setDraft((current) => ({
      ...current,
      steps: current.steps.map((step, position) =>
        position === index ? { ...step, ...changes } : step
      ),
    }));
  }

  return (
    <div className="ev-page">
      <div className="ui-section-head">
        <div>
          <h2>Playbooks</h2>
          <p className="ui-muted">
            Several response actions in order, then a check on whether the attack
            actually stopped. SEER comes with a playbook for each kind of attack it
            detects, mapped to MITRE ATT&amp;CK and the OWASP Top 10, and switched on.
            Steps marked "runs unattended" happen at once; the rest wait for one
            click of approval. Change any of them, or add your own: a playbook you
            write for a rule always takes precedence.
          </p>
        </div>
        <div className="ui-inline">
          <button className="secondary-button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
          {isAdmin && (
            <button className="primary-button" onClick={() => setCreating(true)}>
              <Plus size={15} /> New playbook
            </button>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {success && <SuccessBanner message={success} />}

      {playbooks.length === 0 && !loading ? (
        <Empty
          icon={<ListOrdered size={22} />}
          title="No playbooks yet"
          text="A playbook answers one kind of alert with several actions in order, then watches whether the attacker carried on."
        />
      ) : (
        <div className="ui-wrap">
          {playbooks.map((playbook) => (
            <div className="panel ev-panel" key={playbook.id}>
              <div className="ui-section-head">
                <div>
                  <h3>
                    {playbook.built_in && (
                      <span className="pill pill-good" title="Built into SEER">
                        <ShieldCheck size={12} /> Built-in
                      </span>
                    )}{" "}
                    {playbook.name}
                    {changed.has(playbook.id) && <span className="pill"> edited</span>}
                  </h3>
                  <p className="ui-muted">
                    {answers(playbook)}
                    {" · "}
                    {severityLabel(playbook.minimum_severity)} and above
                    {" · "}
                    {playbook.verify_minutes > 0
                      ? `checks for ${playbook.verify_minutes} min afterwards`
                      : "no check afterwards"}
                  </p>
                </div>
                <div className="ui-inline">
                  <span className={playbook.enabled ? "pill pill-good" : "pill"}>
                    {playbook.enabled ? "Enabled" : "Off"}
                  </span>
                  {isAdmin && (
                    <>
                      <button className="secondary-button" onClick={() => void toggle(playbook)}>
                        {playbook.enabled ? "Turn off" : "Enable"}
                      </button>
                      {playbook.built_in && changed.has(playbook.id) && (
                        <button
                          className="icon-button"
                          title="Restore SEER's version"
                          onClick={() => void restoreDefault(playbook)}
                        >
                          <RotateCcw size={15} />
                        </button>
                      )}
                      <button
                        className="icon-button"
                        title="Delete"
                        onClick={() => void remove(playbook)}
                      >
                        <Trash2 size={15} />
                      </button>
                    </>
                  )}
                </div>
              </div>

              {playbook.description && <p>{playbook.description}</p>}

              <FrameworkTags frameworks={playbook.frameworks} />

              <ol className="playbook-steps">
                {playbook.steps.map((step, index) => (
                  <li key={index}>
                    <strong>{readable(step.action)}</strong>
                    {step.auto_execute && <span className="pill"> runs unattended</span>}
                    {step.continue_on_failure && (
                      <span className="pill"> carries on if it fails</span>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}

      {isAdmin && removed.length > 0 && (
        <>
          <h3 className="ui-section-title">Removed built-in playbooks</h3>
          <div className="ui-wrap">
            {removed.map((entry) => (
              <div className="panel ev-panel" key={entry.key}>
                <div className="ui-section-head">
                  <div>
                    <h3>{entry.name}</h3>
                    <p className="ui-muted">{entry.description}</p>
                  </div>
                  <button className="secondary-button" onClick={() => void addBack(entry)}>
                    <Plus size={15} /> Add back
                  </button>
                </div>
                <FrameworkTags frameworks={entry.frameworks} />
              </div>
            ))}
          </div>
        </>
      )}

      <h3 className="ui-section-title">Recent runs</h3>

      {runs.length === 0 ? (
        <Empty
          icon={<ListOrdered size={22} />}
          title="No runs yet"
          text="A run appears here the first time an alert matches an enabled playbook."
        />
      ) : (
        <div className="ui-wrap">
          {runs.map((run) => {
            const status = RUN_STATUS[run.status] ?? { label: run.status, tone: "neutral" };

            return (
              <div className="panel ev-panel" key={run.id}>
                <div className="ui-section-head">
                  <div>
                    <h3>
                      {run.subject_value ?? "Unknown subject"}{" "}
                      <span className={`pill pill-${status.tone}`}>{status.label}</span>
                    </h3>
                    <p className="ui-muted">
                      Alert #{run.alert_id} · started {new Date(run.started_at).toLocaleString()}
                    </p>
                  </div>
                </div>

                {run.outcome && <p>{run.outcome}</p>}

                <ol className="playbook-steps">
                  {run.step_results.map((result, index) => (
                    <li key={index}>
                      <strong>{readable(result.action)}</strong> — {readable(result.status)}
                      {result.error && <span className="step-error"> {result.error}</span>}
                    </li>
                  ))}
                </ol>
              </div>
            );
          })}
        </div>
      )}

      {creating && (
        <Modal
          title="New playbook"
          onClose={() => setCreating(false)}
          footer={
            <>
              <button className="secondary-button" onClick={() => setCreating(false)}>
                Cancel
              </button>
              <button
                className="primary-button"
                disabled={!draft.name || !draft.steps.some((step) => step.action)}
                onClick={() => void save()}
              >
                Create
              </button>
            </>
          }
        >
          <Field label="Name">
            <input
              className="ui-input"
              value={draft.name}
              onChange={(event) => setDraft({ ...draft, name: event.target.value })}
            />
          </Field>

          <Field label="What it is for">
            <input
              className="ui-input"
              value={draft.description}
              onChange={(event) => setDraft({ ...draft, description: event.target.value })}
            />
          </Field>

          <Field label="Detection rule" hint="Use * for any rule.">
            <input
              className="ui-input"
              value={draft.rule_name}
              onChange={(event) => setDraft({ ...draft, rule_name: event.target.value })}
            />
          </Field>

          <Field label="Minimum severity">
            <select
              className="ui-select"
              value={draft.minimum_severity}
              onChange={(event) =>
                setDraft({ ...draft, minimum_severity: Number(event.target.value) })
              }
            >
              {[1, 2, 3, 4, 5].map((value) => (
                <option key={value} value={value}>
                  {severityLabel(value)} and above
                </option>
              ))}
            </select>
          </Field>

          <Field
            label="Watch the attacker for"
            hint="After the steps run, SEER checks whether the activity carried on. Zero skips the check."
          >
            <select
              className="ui-select"
              value={draft.verify_minutes}
              onChange={(event) =>
                setDraft({ ...draft, verify_minutes: Number(event.target.value) })
              }
            >
              {[0, 5, 10, 30, 60].map((value) => (
                <option key={value} value={value}>
                  {value === 0 ? "Do not check" : `${value} minutes`}
                </option>
              ))}
            </select>
          </Field>

          {draft.steps.map((step, index) => {
            const definition = actions.find((item) => item.name === step.action);

            return (
              <Field key={index} label={`Step ${index + 1}`}>
                <select
                  className="ui-select"
                  value={step.action}
                  onChange={(event) => setStep(index, { action: event.target.value, auto_execute: false })}
                >
                  <option value="">Choose an action…</option>
                  {actions.map((item) => (
                    <option key={item.name} value={item.name}>
                      {readable(item.name)}
                      {item.destructive ? " (destructive)" : ""}
                    </option>
                  ))}
                </select>

                {definition && (
                  <>
                    <p className="ui-muted">{definition.description}</p>
                    <label className="ui-check">
                      <input
                        type="checkbox"
                        checked={step.continue_on_failure}
                        onChange={(event) =>
                          setStep(index, { continue_on_failure: event.target.checked })
                        }
                      />
                      Carry on if this step fails
                    </label>
                    {definition.can_run_unattended ? (
                      <label className="ui-check">
                        <input
                          type="checkbox"
                          checked={step.auto_execute}
                          onChange={(event) =>
                            setStep(index, { auto_execute: event.target.checked })
                          }
                        />
                        Run without waiting for approval
                      </label>
                    ) : (
                      <p className="ui-muted">
                        This action always waits for someone to approve it.
                      </p>
                    )}
                  </>
                )}
              </Field>
            );
          })}

          {draft.steps.length < 10 && (
            <button
              type="button"
              className="secondary-button"
              onClick={() => setDraft({ ...draft, steps: [...draft.steps, EMPTY_STEP] })}
            >
              <Plus size={15} /> Add a step
            </button>
          )}
        </Modal>
      )}
    </div>
  );
}
