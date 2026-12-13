import { useCallback, useEffect, useState } from "react";
import { ArrowDown, ArrowUp, ListOrdered, Pencil, Plus, RefreshCw, RotateCcw, ShieldCheck, Trash2, X } from "lucide-react";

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
import { confirmDialog } from "../components/Dialog";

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

function blankDraft() {
  return {
    name: "",
    description: "",
    rule_name: "*",
    match_rules: "",
    match_techniques: "",
    minimum_severity: 4,
    verify_minutes: 10,
    steps: [EMPTY_STEP],
  };
}

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export default function PlaybooksPage({ isAdmin }: { isAdmin: boolean }) {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [actions, setActions] = useState<PlaybookAction[]>([]);
  const [library, setLibrary] = useState<LibraryPlaybook[]>([]);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  // The playbook being changed, or null when the form makes a new one.
  const [editing, setEditing] = useState<Playbook | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState("");

  const [draft, setDraft] = useState(blankDraft());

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

  function startNew() {
    setEditing(null);
    setDraft(blankDraft());
    setFormError("");
    setCreating(true);
  }

  function startEdit(playbook: Playbook) {
    setEditing(playbook);
    setDraft({
      name: playbook.name,
      description: playbook.description ?? "",
      rule_name: playbook.rule_name ?? "",
      match_rules: (playbook.match_rules ?? []).join(", "),
      match_techniques: (playbook.match_techniques ?? []).join(", "),
      minimum_severity: playbook.minimum_severity,
      verify_minutes: playbook.verify_minutes,
      steps: playbook.steps.length ? playbook.steps.map((step) => ({ ...step })) : [EMPTY_STEP],
    });
    setFormError("");
    setCreating(true);
  }

  function closeForm() {
    setCreating(false);
    setEditing(null);
    setFormError("");
  }

  async function save() {
    setError("");
    setFormError("");
    setSaving(true);

    const body = {
      name: draft.name.trim(),
      description: draft.description.trim(),
      rule_name: draft.rule_name.trim(),
      match_rules: splitList(draft.match_rules),
      match_techniques: splitList(draft.match_techniques).map((item) => item.toUpperCase()),
      minimum_severity: draft.minimum_severity,
      verify_minutes: draft.verify_minutes,
      steps: draft.steps.filter((step) => step.action),
    };

    try {
      if (editing) {
        await soc.updatePlaybook(editing.id, body);
        setSuccess(
          editing.built_in
            ? `Changes to "${body.name}" saved. Restore SEER's version at any time with the restore button.`
            : `Changes to "${body.name}" saved.`,
        );
      } else {
        await soc.createPlaybook({ ...body, enabled: false });
        setSuccess("Playbook created. It stays off until you enable it.");
      }

      closeForm();
      await load();
    } catch (err) {
      // Shown inside the form, so the person sees why and keeps their edits.
      setFormError(errorText(err, "The playbook could not be saved."));
    } finally {
      setSaving(false);
    }
  }

  function moveStep(index: number, offset: -1 | 1) {
    setDraft((current) => {
      const steps = [...current.steps];
      const target = index + offset;

      if (target < 0 || target >= steps.length) return current;

      [steps[index], steps[target]] = [steps[target], steps[index]];
      return { ...current, steps };
    });
  }

  function removeStep(index: number) {
    setDraft((current) => ({
      ...current,
      steps: current.steps.length > 1 ? current.steps.filter((_, position) => position !== index) : [EMPTY_STEP],
    }));
  }

  async function toggle(playbook: Playbook) {
    setError("");

    // Turning a playbook on means SEER may act on real alerts, so confirm it.
    if (
      !playbook.enabled &&
      !(await confirmDialog({
        title: `Turn on "${playbook.name}"?`,
        message:
          `From now on SEER runs its ${playbook.steps.length} ` +
          `step${playbook.steps.length === 1 ? "" : "s"} on matching alerts. ` +
          "Steps marked \"runs unattended\" happen straight away; the rest wait for approval.",
        confirmLabel: "Turn on",
      }))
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
    if (
      !(await confirmDialog({
        title: `Delete "${playbook.name}"?`,
        message: playbook.built_in
          ? "This is one of SEER's built-in playbooks. You can add it back later from \"Removed built-in playbooks\"."
          : "This playbook and its steps are deleted. Past runs stay in the history.",
        confirmLabel: "Delete playbook",
        danger: true,
      }))
    ) {
      return;
    }

    try {
      await soc.deletePlaybook(playbook.id);
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function restoreDefault(playbook: Playbook) {
    if (
      !(await confirmDialog({
        title: `Restore SEER's version of "${playbook.name}"?`,
        message: "Your changes to this playbook are replaced by the version SEER ships with.",
        confirmLabel: "Restore",
        danger: true,
      }))
    ) {
      return;
    }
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
    <div className="ev-page playbook-page">
      <div className="ui-section-head">
        <div>
          <p className="ui-muted">
            SEER comes with a playbook for each kind of attack it detects, mapped to
            MITRE ATT&amp;CK and the OWASP Top 10, and switched on.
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
            <button className="primary-button" onClick={startNew}>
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
        <div className="playbook-list">
          {playbooks.map((playbook) => (
            <div className="panel ev-panel playbook-card" key={playbook.id}>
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
                        title="Edit"
                        aria-label={`Edit ${playbook.name}`}
                        onClick={() => startEdit(playbook)}
                      >
                        <Pencil size={15} />
                      </button>
                      <button
                        className="icon-button"
                        title="Delete"
                        aria-label={`Delete ${playbook.name}`}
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
          <div className="playbook-list">
            {removed.map((entry) => (
              <div className="panel ev-panel playbook-card" key={entry.key}>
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
        <div className="playbook-list">
          {runs.map((run) => {
            const status = RUN_STATUS[run.status] ?? { label: run.status, tone: "neutral" };

            return (
              <div className="panel ev-panel playbook-card" key={run.id}>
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
          title={editing ? `Edit "${editing.name}"` : "New playbook"}
          onClose={closeForm}
          footer={
            <>
              <button className="secondary-button" onClick={closeForm}>
                Cancel
              </button>
              <button
                className="primary-button"
                disabled={saving || !draft.name.trim() || !draft.steps.some((step) => step.action)}
                onClick={() => void save()}
              >
                {saving ? "Saving…" : editing ? "Save changes" : "Create"}
              </button>
            </>
          }
        >
          {editing?.built_in && (
            <p className="ui-muted playbook-form-note">
              This is one of SEER's built-in playbooks. Your changes take effect at once, and
              you can put SEER's version back at any time.
            </p>
          )}
          {formError && <ErrorBanner message={formError} />}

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

          <Field
            label="Detection rule"
            hint="One exact rule name. Use * for any rule. Leave empty when the fields below say what it answers."
          >
            <input
              className="ui-input"
              value={draft.rule_name}
              onChange={(event) => setDraft({ ...draft, rule_name: event.target.value })}
            />
          </Field>

          <Field
            label="Also answers these rules"
            hint="Comma-separated. * matches anything, for example persistence:* or web:sql injection."
          >
            <input
              className="ui-input"
              value={draft.match_rules}
              placeholder="e.g. persistence:*, malware:known hash"
              onChange={(event) => setDraft({ ...draft, match_rules: event.target.value })}
            />
          </Field>

          <Field
            label="And alerts tagged with these ATT&CK techniques"
            hint="Comma-separated technique IDs. Covers new detections SEER adds later."
          >
            <input
              className="ui-input"
              value={draft.match_techniques}
              placeholder="e.g. T1110, T1547"
              onChange={(event) => setDraft({ ...draft, match_techniques: event.target.value })}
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
              {/* The playbook's own value is always offered, so editing one set
                  to an unusual length never silently changes it. */}
              {[...new Set([0, 5, 10, 15, 30, 60, draft.verify_minutes])]
                .sort((a, b) => a - b)
                .map((value) => (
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
                <div className="playbook-step-tools">
                  <button
                    type="button"
                    className="icon-button"
                    title="Move up"
                    aria-label={`Move step ${index + 1} up`}
                    disabled={index === 0}
                    onClick={() => moveStep(index, -1)}
                  >
                    <ArrowUp size={14} />
                  </button>
                  <button
                    type="button"
                    className="icon-button"
                    title="Move down"
                    aria-label={`Move step ${index + 1} down`}
                    disabled={index === draft.steps.length - 1}
                    onClick={() => moveStep(index, 1)}
                  >
                    <ArrowDown size={14} />
                  </button>
                  <button
                    type="button"
                    className="icon-button"
                    title="Remove step"
                    aria-label={`Remove step ${index + 1}`}
                    onClick={() => removeStep(index)}
                  >
                    <X size={14} />
                  </button>
                </div>
                <select
                  className="ui-select"
                  value={step.action}
                  onChange={(event) => setStep(index, { action: event.target.value, auto_execute: false, parameters: {} })}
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
