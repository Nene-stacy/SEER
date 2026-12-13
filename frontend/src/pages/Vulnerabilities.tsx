import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  ChevronRight,
  Upload,
  Check,
  FileCode,
  Flame,
  Globe,
  KeyRound,
  Network,
  Play,
  Plus,
  Radio,
  Server,
  Trash2,
} from "lucide-react";

import {
  api,
  type DataSource,
  type RemediationGroup,
  type TemplateStatus,
  type EngineStatus,
  type UnassessedAsset,
  type VulnFinding,
  type VulnPosture,
  type VulnScan,
  type VulnTarget,
} from "../lib/api";
import { errorText } from "../lib/format";
import { askDialog } from "../components/Dialog";

/**
 * What is wrong, before anyone attacks it.
 *
 * The page is built around the fix rather than the finding: every row
 * opens to the exact change that closes it, because the person reading
 * this is usually the person who has to make that change tonight.
 */

const KINDS = [
  {
    id: "web",
    label: "Web application",
    icon: Globe,
    blurb: "A site or web app you run. SEER checks it the way a visitor would.",
    placeholder: "https://www.yourcompany.com",
  },
  {
    id: "network",
    label: "Machine on the network",
    icon: Network,
    blurb: "SEER checks which services answer from outside the machine.",
    placeholder: "192.168.1.10 or server.yourcompany.local",
  },
  {
    id: "code",
    label: "The application's own code",
    icon: FileCode,
    blurb:
      "SEER reads the source for injection, missing authorization, committed keys and old dependencies.",
    placeholder: "/srv/app  (a folder SEER can see), or upload a zip below",
  },
  {
    id: "device",
    label: "Device running the agent",
    icon: Server,
    blurb:
      "SEER matches the software already reported by the agent against published vulnerabilities.",
    placeholder: "",
  },
];

const BANDS: Record<string, { label: string; className: string }> = {
  URGENT: { label: "Fix now", className: "risk-urgent" },
  HIGH: { label: "Fix this week", className: "risk-high" },
  MEDIUM: { label: "Planned", className: "risk-medium" },
  LOW: { label: "When convenient", className: "risk-low" },
};

function severityLabel(value: number) {
  if (value >= 5) return "Critical";
  if (value >= 4) return "High";
  if (value >= 3) return "Medium";
  if (value >= 2) return "Low";
  return "Informational";
}

function when(value: string | null | undefined) {
  if (!value) return "never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "never" : date.toLocaleString();
}

function ageInDays(value: string) {
  const first = new Date(value).getTime();
  if (Number.isNaN(first)) return 0;
  return Math.floor((Date.now() - first) / 86_400_000);
}

/**
 * What the last check actually did.
 *
 * The important case is the unhappy one. A check that could not reach
 * the site reports nothing, and a row of zeroes reads exactly like a
 * clean result — which is the most misleading thing a security tool can
 * do. So a failure is stated in words, with what to do about it.
 */
/**
 * Collects the credentials SEER scans a target with — a web login for a web
 * app, SSH for a host. The password is write-only: the server returns only
 * whether something is set, never the secret, so the field is always blank
 * and left blank to keep what is already stored.
 */
function CredentialsEditor({
  target,
  onSaved,
  onError,
}: {
  target: VulnTarget;
  onSaved: () => void;
  onError: (message: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  // Web login fields
  const [loginUrl, setLoginUrl] = useState("/login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [marker, setMarker] = useState("");
  // SSH fields
  const [sshUser, setSshUser] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshPort, setSshPort] = useState(22);

  const isWeb = target.kind === "web";

  async function save() {
    setBusy(true);
    try {
      if (isWeb) {
        await api.setWebLogin(target.id, {
          login_url: loginUrl,
          username,
          password,
          logged_in_marker: marker || null,
        });
      } else {
        await api.setSshCredentials(target.id, {
          username: sshUser,
          password: sshPassword || null,
          port: sshPort,
        });
      }
      onSaved();
    } catch (err) {
      onError(errorText(err, "Could not save those credentials."));
    } finally {
      setBusy(false);
    }
  }

  async function clearIt() {
    setBusy(true);
    try {
      await api.clearCredentials(target.id, isWeb ? "web_login" : "ssh");
      onSaved();
    } catch (err) {
      onError(errorText(err, "Could not clear those credentials."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="vuln-creds">
      {isWeb ? (
        <>
          <p className="vuln-creds-intro">
            A test account SEER signs in with, so it scans the pages behind the
            login — where most of the real risk is. Use a dedicated low-value
            account. The password is stored encrypted and never shown again.
          </p>
          <div className="vuln-creds-grid">
            <label>
              Login URL (path)
              <input value={loginUrl} onChange={(e) => setLoginUrl(e.target.value)} placeholder="/login" />
            </label>
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} />
            </label>
            <label>
              Password
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </label>
            <label>
              Text shown only when logged in (optional)
              <input value={marker} onChange={(e) => setMarker(e.target.value)} placeholder="e.g. Sign out" />
            </label>
          </div>
        </>
      ) : (
        <>
          <p className="vuln-creds-intro">
            SSH access lets SEER read the host's installed packages and flag the
            ones with known vulnerabilities — the ones a port scan cannot see.
            SEER runs read-only commands and changes nothing. Stored encrypted.
          </p>
          <div className="vuln-creds-grid">
            <label>
              SSH username
              <input value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
            </label>
            <label>
              Password
              <input type="password" value={sshPassword} onChange={(e) => setSshPassword(e.target.value)} />
            </label>
            <label>
              Port
              <input
                type="number"
                value={sshPort}
                onChange={(e) => setSshPort(Number(e.target.value) || 22)}
              />
            </label>
          </div>
        </>
      )}
      <div className="vuln-creds-actions">
        <button type="button" className="primary-button" onClick={save} disabled={busy}>
          {busy ? "Saving…" : "Save credentials"}
        </button>
        {((isWeb && target.credentials?.web_login) ||
          (!isWeb && target.credentials?.ssh)) && (
          <button type="button" className="link-button" onClick={clearIt} disabled={busy}>
            Remove stored credentials
          </button>
        )}
      </div>
    </div>
  );
}

function ScanReport({ scan, target }: { scan?: VulnScan; target: VulnTarget }) {
  if (!scan) {
    return (
      <div className="vuln-report">
        <p className="report-empty">
          {target.name} has not been checked yet. Use “Check now” to run the
          first assessment.
        </p>
      </div>
    );
  }

  if (scan.status === "FAILED") {
    return (
      <div className="vuln-report">
        <div className="report-error">
          <AlertTriangle size={15} />
          <span>
            <strong>This check could not run, so nothing was assessed.</strong>
            <br />
            {scan.error ?? "SEER did not say why."}
          </span>
        </div>
        <p className="vuln-report-hint">
          Nothing found does not mean nothing is wrong — it means SEER could not
          look. Attempted {when(scan.started_at)}.
        </p>
      </div>
    );
  }

  const bySeverity = scan.summary?.by_severity ?? {};
  const examined = (scan.summary?.examined ?? {}) as Record<string, unknown>;
  const total = scan.summary?.total ?? 0;

  const lines: string[] = [];

  if (examined.status_code) {
    lines.push(`The site answered with HTTP ${examined.status_code}.`);
  }

  if (typeof examined.pages_crawled === "number") {
    lines.push(
      examined.pages_crawled > 1
        ? `${examined.pages_crawled} pages were crawled and checked, not just the home page.`
        : `One page was reachable to check.`,
    );
  }

  if (Array.isArray(examined.technologies) && examined.technologies.length > 0) {
    lines.push(`Built on: ${(examined.technologies as string[]).join(", ")}.`);
  }

  if (examined.authenticated) {
    lines.push("Scanned while signed in, so the pages behind the login were checked too.");
  }

  if (typeof examined.auth_note === "string" && examined.auth_note) {
    lines.push(examined.auth_note as string);
  }

  if (examined.credentialed === true && typeof examined.credentialed_note === "string") {
    lines.push(`Credentialed host read: ${examined.credentialed_note}`);
  }

  if (examined.credentialed === false && typeof examined.credentialed_note === "string") {
    lines.push(examined.credentialed_note as string);
  }

  if (examined.server) {
    lines.push(`It identifies itself as ${examined.server}.`);
  }

  if (typeof examined.ports_checked === "number") {
    const ports = Array.isArray(examined.open_ports)
      ? (examined.open_ports as { port: number; service: string; product?: string }[])
      : [];
    lines.push(`${examined.ports_checked} ports checked, ${ports.length} answering.`);

    for (const entry of ports) {
      lines.push(
        `Port ${entry.port}: ${entry.product || entry.service}` +
          (entry.product ? ` (${entry.service})` : "") +
          ".",
      );
    }
  }

  if (Array.isArray(examined.web_services)) {
    for (const web of examined.web_services as {
      port: number;
      scheme: string;
      assessed: boolean;
      pages_crawled?: number;
      technologies?: string[];
      note?: string;
    }[]) {
      lines.push(
        web.assessed
          ? `The ${web.scheme.toUpperCase()} server on port ${web.port} was assessed in full: ` +
              `${web.pages_crawled ?? 1} page${web.pages_crawled === 1 ? "" : "s"} crawled` +
              (web.technologies?.length ? `, built on ${web.technologies.join(", ")}` : "") +
              "."
          : `The web server on port ${web.port} could not be assessed${web.note ? `: ${web.note}` : "."}`,
      );
    }
  }

  if (examined.code) {
    lines.push(`Read the code at ${examined.code}.`);
  }

  if (typeof examined.files_read === "number") {
    lines.push(
      `${examined.files_read.toLocaleString()} source files read ` +
        `(${Number(examined.lines_read ?? 0).toLocaleString()} lines)` +
        (Array.isArray(examined.languages) && examined.languages.length > 0
          ? `: ${(examined.languages as string[]).join(", ")}.`
          : "."),
    );

    const confident = Number(examined.confident ?? 0);
    const reading = Number(examined.needs_reading ?? 0);

    if (confident || reading) {
      lines.push(
        `${confident} flaw${confident === 1 ? "" : "s"} where SEER followed the data itself` +
          (reading ? `, and ${reading} pattern match${reading === 1 ? "" : "es"} worth reading.` : "."),
      );
    }

    const deps = examined.dependencies as
      | { checked?: number; vulnerable?: number; lockfiles?: string[]; note?: string }
      | undefined;

    if (deps?.note) {
      lines.push(deps.note);
    } else if (deps?.checked) {
      lines.push(
        `${deps.checked} locked dependencies checked against the OSV database` +
          (deps.vulnerable ? `, ${deps.vulnerable} with a published vulnerability.` : ", none vulnerable."),
      );
    }

    const skipped = examined.skipped as Record<string, number> | undefined;

    if (skipped && Object.keys(skipped).length > 0) {
      const parts = Object.entries(skipped).map(([reason, count]) =>
        `${count} ${reason.replace(/_/g, " ")}`,
      );
      lines.push(`Skipped: ${parts.join(", ")}.`);
    }
  }

  const tpl = examined.templates as
    | { run?: number; templates?: number; requests?: number; matched?: number; error?: string;
        needs_active_testing?: number | null; unsupported?: number | null }
    | null
    | undefined;

  if (tpl?.error) {
    lines.push(tpl.error);
  } else if (tpl && typeof tpl.run === "number") {
    lines.push(
      `Detection templates: ${tpl.run} of ${tpl.templates ?? tpl.run} applicable checks ran ` +
        `(${tpl.requests ?? 0} requests), ${tpl.matched ?? 0} matched.` +
        (tpl.needs_active_testing ? ` ${tpl.needs_active_testing} more need active testing, which is off.` : ""),
    );
  }

  const act = examined.active as
    | { ran?: boolean; points_tested?: number; requests?: number; confirmed?: number;
        writes_tested?: boolean; error?: string }
    | null
    | undefined;

  if (act?.error) {
    lines.push(act.error);
  } else if (act?.ran) {
    const zap = (act as { zap?: { ran?: boolean; alerts?: number; added?: number } }).zap;

    if (zap?.ran) {
      lines.push(
        `OWASP ZAP also ran its active scan: ${zap.alerts ?? 0} alerts, ` +
          `${zap.added ?? 0} added to this report.`,
      );
    }

    lines.push(
      `Active testing: sent crafted inputs to ${act.points_tested ?? 0} parameter` +
        `${act.points_tested === 1 ? "" : "s"} (${act.requests ?? 0} requests) and ` +
        `confirmed ${act.confirmed ?? 0} ` +
        `${(act.confirmed ?? 0) === 1 ? "flaw is" : "flaws are"} really exploitable.`,
    );
  }

  const api = examined.api as { operations?: number; probed?: number; spec?: string | null } | null;

  if (api?.spec) {
    lines.push(
      `The API describes itself at ${api.spec}: ${api.operations ?? 0} operations, ` +
        `${api.probed ?? 0} requested without credentials to see what answers.`,
    );
  }

  if (examined.imported_from) {
    lines.push(
      `Imported from a ${String(examined.imported_from)} report` +
        (examined.file ? ` (${String(examined.file)})` : "") +
        `. SEER scored these findings against what is being attacked, as it does its own.`,
    );
  }

  if (typeof examined.packages_checked === "number") {
    lines.push(
      `${examined.packages_checked} installed packages matched against ${
        examined.ecosystem ?? "the advisory feed"
      }.`,
    );
  }

  if (typeof examined.programs_installed === "number") {
    lines.push(
      `${examined.programs_installed} installed programs reported, ` +
        `${examined.programs_recognised ?? 0} of them recognised well enough to look up. ` +
        `${examined.updates_seen ?? 0} Windows updates on record.`,
    );
  }

  if (examined.note) {
    lines.push(String(examined.note));
  }

  return (
    <div className="vuln-report">
      <div className="vuln-report-head">
        <strong>
          {total === 0
            ? "Checked, nothing found"
            : `${total} finding${total === 1 ? "" : "s"}`}
        </strong>
        <span>{when(scan.finished_at ?? scan.started_at)}</span>
      </div>

      {lines.length > 0 && (
        <ul className="vuln-report-lines">
          {lines.map((line, index) => (
            <li key={index}>{line}</li>
          ))}
        </ul>
      )}

      {total > 0 && (
        <div className="vuln-report-counts">
          {[5, 4, 3, 2, 1].map((level) => {
            const count = Number(bySeverity[String(level)] ?? 0);
            return count > 0 ? (
              <span key={level} className={`severity-badge severity-badge-${level}`}>
                {count} {severityLabel(level)}
              </span>
            ) : null;
          })}
        </div>
      )}

      {total === 0 && (
        <p className="vuln-report-hint">
          SEER reached {target.address || target.name} and ran every check it has
          without finding a problem. If that seems unlikely, the checks here are
          deliberately non-intrusive — they look at configuration, exposure and
          known vulnerable versions, and will not find flaws in the
          application's own code.
        </p>
      )}

      {typeof scan.summary?.fixed === "number" && scan.summary.fixed > 0 && (
        <p className="vuln-report-hint">
          {scan.summary.fixed} previously reported{" "}
          {scan.summary.fixed === 1 ? "problem is" : "problems are"} gone since the
          last check, and {scan.summary.fixed === 1 ? "has" : "have"} been closed.
        </p>
      )}
    </div>
  );
}

export default function VulnerabilitiesPage({ isAdmin }: { isAdmin: boolean }) {
  const [targets, setTargets] = useState<VulnTarget[]>([]);
  const [findings, setFindings] = useState<VulnFinding[]>([]);
  const [devices, setDevices] = useState<DataSource[]>([]);
  const [groups, setGroups] = useState<RemediationGroup[]>([]);
  const [hardening, setHardening] = useState<RemediationGroup[]>([]);
  const [showHardening, setShowHardening] = useState(false);
  const [missing, setMissing] = useState<UnassessedAsset[]>([]);
  const [posture, setPosture] = useState<VulnPosture | null>(null);
  const [scans, setScans] = useState<VulnScan[]>([]);
  const [openReport, setOpenReport] = useState<number | null>(null);
  const [openCreds, setOpenCreds] = useState<number | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [openJob, setOpenJob] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<string>("nginx");
  const importInput = useRef<HTMLInputElement>(null);
  const codeInput = useRef<HTMLInputElement>(null);
  const [adding, setAdding] = useState(false);
  const [kind, setKind] = useState("web");
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [deviceId, setDeviceId] = useState<number | "">("");
  const [owns, setOwns] = useState(false);
  const [wantsActive, setWantsActive] = useState(false);
  const [busy, setBusy] = useState<number | "add" | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [templates, setTemplates] = useState<TemplateStatus | null>(null);
  const [engines, setEngines] = useState<EngineStatus | null>(null);

  const load = useCallback(async () => {
    try {
      const [
        loadedTargets,
        loadedFindings,
        loadedGroups,
        loadedHardening,
        loadedMissing,
        loadedPosture,
        loadedScans,
      ] = await Promise.all([
        api.getVulnTargets(),
        api.getVulnFindings("OPEN"),
        api.getRemediationGroups(),
        api.getHardeningGroups(),
        api.getUnassessedAssets(),
        api.getVulnPosture(),
        api.getVulnScans(),
      ]);
      setScans(loadedScans);
      setGroups(loadedGroups);
      setHardening(loadedHardening);
      setMissing(loadedMissing);
      setPosture(loadedPosture);
      setTargets(loadedTargets);
      // The API already orders by risk; sorting again here means the
      // ordering survives a cached or out-of-order response, and ordering
      // is the whole point of this page.
      setFindings(
        [...loadedFindings.filter((f) => f.category !== "hardening")].sort(
          (a, b) => b.risk_score - a.risk_score || b.severity - a.severity,
        ),
      );
    } catch (err) {
      setError(errorText(err, "Could not load the assessment."));
    }
  }, []);

  useEffect(() => {
    load();
    api.getDataSources().then(setDevices).catch(() => undefined);
    api.getTemplateStatus().then(setTemplates).catch(() => undefined);
    api.getEngineStatus().then(setEngines).catch(() => undefined);
  }, [load]);

  // While an update runs, check back until it has finished.
  useEffect(() => {
    if (!templates?.updating) return;
    const timer = window.setInterval(() => {
      api.getTemplateStatus().then(setTemplates).catch(() => undefined);
    }, 4000);
    return () => window.clearInterval(timer);
  }, [templates?.updating]);

  async function updateTemplates() {
    setError("");
    try {
      await api.updateTemplates();
      setTemplates((current) => (current ? { ...current, updating: true } : current));
    } catch (err) {
      setError(errorText(err, "Could not start the template update."));
    }
  }

  async function addTarget() {
    setBusy("add");
    setError("");

    try {
      await api.addVulnTarget({
        kind,
        name: name.trim(),
        address: kind === "device" ? undefined : address.trim(),
        data_source_id: kind === "device" && deviceId !== "" ? Number(deviceId) : undefined,
        i_own_this: owns,
        active_testing: kind === "web" ? wantsActive : false,
      });
      setAdding(false);
      setName("");
      setAddress("");
      setDeviceId("");
      setOwns(false);
      setWantsActive(false);
      await load();
    } catch (err) {
      setError(errorText(err, "Could not add that."));
    } finally {
      setBusy(null);
    }
  }

  // Targets being assessed right now. Several can run at once: starting one
  // never waits for another, and the page stays usable while they run.
  const [scanning, setScanning] = useState<Record<number, string>>({});
  // The live stage of each running scan ("Mapping the site", "Testing the
  // site's own inputs", ...), so the button says what is happening rather
  // than sitting on a blank spinner.
  const [scanStage, setScanStage] = useState<Record<number, string>>({});

  async function scan(target: VulnTarget) {
    if (scanning[target.id]) {
      return;
    }

    setError("");
    setNotice("");
    setScanning((current) => ({ ...current, [target.id]: target.name }));

    try {
      const started = await api.scanVulnTarget(target.id, true);

      if (started.status !== "RUNNING") {
        finishScan(target.id, target.name, started);
      }
    } catch (err) {
      setError(errorText(err, "Could not run that assessment."));
      setScanning((current) => {
        const { [target.id]: _gone, ...rest } = current;
        return rest;
      });
    }
  }

  function finishScan(targetId: number, name: string, result: VulnScan) {
    setScanning((current) => {
      const { [targetId]: _gone, ...rest } = current;
      return rest;
    });
    setScanStage((current) => {
      const { [targetId]: _gone, ...rest } = current;
      return rest;
    });

    if (result.status === "FAILED") {
      setError(result.error ?? `The assessment of ${name} could not run.`);
    } else {
      const total = result.summary?.total ?? 0;
      const fixed = result.summary?.fixed ?? 0;
      setNotice(
        total === 0
          ? `Nothing found on ${name}.`
          : `${total} finding${total === 1 ? "" : "s"} on ${name}` +
            (fixed ? `, and ${fixed} confirmed fixed since last time.` : "."),
      );
    }

    void load();
  }

  useEffect(() => {
    const ids = Object.keys(scanning).map(Number);

    if (ids.length === 0) {
      return;
    }

    const timer = window.setInterval(async () => {
      try {
        const recent = await api.getVulnScans();

        for (const id of ids) {
          const latest = recent.find((item) => item.target_id === id);

          if (latest && latest.status !== "RUNNING") {
            finishScan(id, scanning[id], latest);
          } else if (latest?.progress?.label) {
            const label = latest.progress.label;
            setScanStage((current) =>
              current[id] === label ? current : { ...current, [id]: label },
            );
          }
        }
      } catch {
        // Keep waiting: a missed poll is not a failed assessment.
      }
    }, 3000);

    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanning]);

  async function uploadCode(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";

    if (!file) {
      return;
    }

    setBusy("add");
    setError("");
    setNotice("");

    try {
      const result = await api.uploadCode(file, file.name.replace(/\.[^.]+$/, ""));
      const total = result.scan.summary?.total ?? 0;
      setNotice(
        total > 0
          ? `Read the code and found ${total} flaw${total === 1 ? "" : "s"}. Open the row to see what was read.`
          : "Read the code and found nothing. Open the row to see what was read.",
      );
      await load();
    } catch (err) {
      setError(errorText(err, "Could not read that code."));
    } finally {
      setBusy(null);
    }
  }

  async function importReport(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";

    if (!file) {
      return;
    }

    setBusy("add");
    setError("");
    setNotice("");

    try {
      const result = await api.importVulnReport(file, file.name.replace(/\.[^.]+$/, ""));
      setNotice(
        `Imported ${result.imported} finding${result.imported === 1 ? "" : "s"} from a ` +
          `${result.tool} report. They are scored against what is being attacked like SEER's own.`,
      );
      await load();
    } catch (err) {
      setError(errorText(err, "Could not import that report."));
    } finally {
      setBusy(null);
    }
  }

  async function remove(target: VulnTarget) {
    setBusy(target.id);

    try {
      await api.removeVulnTarget(target.id);
      await load();
    } catch (err) {
      setError(errorText(err, "Could not remove that."));
    } finally {
      setBusy(null);
    }
  }

  async function notFound(finding: VulnFinding) {
    const reason = await askDialog({
      title: "Mark as not a real problem?",
      message: `"${finding.title}" is closed as a false positive. Your reason is kept so the check can be improved.`,
      label: "Why is this not a real problem?",
      placeholder: "e.g. The service is not reachable from outside; the version is patched by the vendor.",
      multiline: true,
      confirmLabel: "Mark as false positive",
    });

    if (!reason) return;

    try {
      await api.markVulnFalsePositive(finding.id, reason);
      await load();
    } catch (err) {
      setError(errorText(err, "Could not mark that."));
    }
  }

  async function toggleSchedule(target: VulnTarget) {
    try {
      await api.setVulnSchedule(target.id, {
        auto_scan: !target.auto_scan,
        interval_hours: target.scan_interval_hours || 24,
        hour_utc: target.scan_hour_utc ?? 2,
      });
      await load();
    } catch (err) {
      setError(errorText(err, "Could not change the schedule."));
    }
  }

  async function accept(finding: VulnFinding) {
    const reason = await askDialog({
      title: "Accept this risk instead of fixing it?",
      message: `"${finding.title}" stays on record as an accepted risk, with your reason.`,
      label: "Why is it being accepted?",
      placeholder: "e.g. The system is retired next month; a firewall rule blocks access meanwhile.",
      multiline: true,
      confirmLabel: "Accept risk",
      danger: true,
    });

    if (!reason) return;

    try {
      await api.acceptVulnFinding(finding.id, reason);
      await load();
    } catch (err) {
      setError(errorText(err, "Could not accept that finding."));
    }
  }

  const byBand = ["URGENT", "HIGH", "MEDIUM", "LOW"].map((band) => ({
    band,
    label: BANDS[band].label,
    className: BANDS[band].className,
    count: findings.filter((finding) => finding.risk_band === band).length,
  }));

  const attacked = findings.filter((finding) => finding.under_attack);

  const targetName = (id: number) =>
    targets.find((target) => target.id === id)?.name ?? "Removed";

  return (
    <div className="vuln-page">
      {error && (
        <div className="report-error">
          <AlertTriangle size={15} />
          <span>{error}</span>
        </div>
      )}

      {notice && <div className="vuln-notice">{notice}</div>}

      {posture?.metrics && posture.metrics.devices_known > 0 && (
        <div className="vuln-metrics">
          <div className="vuln-metric">
            <strong>{posture.metrics.coverage_percent ?? 0}%</strong>
            <span>of your machines assessed</span>
            <small>
              {posture.metrics.devices_assessed} of {posture.metrics.devices_known}
            </small>
          </div>
          <div className="vuln-metric">
            <strong className={posture.metrics.overdue > 0 ? "vuln-metric-bad" : undefined}>
              {posture.metrics.overdue}
            </strong>
            <span>past their deadline</span>
            <small>of {posture.metrics.open} still open</small>
          </div>
          <div className="vuln-metric">
            <strong>{posture.metrics.fixed_in_period}</strong>
            <span>fixed in the last 30 days</span>
            {posture.metrics.median_days_to_fix !== null && (
              <small>typically {posture.metrics.median_days_to_fix} days</small>
            )}
          </div>
          <div className="vuln-metric">
            <strong>{posture.under_attack ?? 0}</strong>
            <span>being attacked now</span>
            {(posture.exploited_in_wild ?? 0) > 0 && (
              <small>{posture.exploited_in_wild} known exploited</small>
            )}
          </div>
        </div>
      )}

      {missing.length > 0 && (
        <div className="vuln-gap">
          <AlertTriangle size={15} />
          <span>
            {missing.length === 1
              ? "One machine is sending logs to SEER but has never been assessed"
              : `${missing.length} machines are sending logs to SEER but have never been assessed`}
            : {missing.slice(0, 4).map((asset) => asset.name).join(", ")}
            {missing.length > 4 ? ` and ${missing.length - 4} more` : ""}.
            {isAdmin ? " Add them above to include them." : ""}
          </span>
        </div>
      )}

      {groups.length > 0 && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>What to do first</h2>
              <p>
                Each of these is one job. Doing it clears every finding listed
                against it.
              </p>
            </div>
          </div>

          <ol className="vuln-queue">
            {groups.slice(0, 8).map((group) => (
              <li key={group.key} className="vuln-queue-item">
                <span
                  className={`risk-chip ${
                    BANDS[group.best_band]?.className ?? "risk-low"
                  }`}
                >
                  {BANDS[group.best_band]?.label}
                </span>
                <span className="vuln-queue-body">
                  <strong>{group.action}</strong>
                  <small>
                    Closes {group.findings} finding{group.findings === 1 ? "" : "s"}
                    {group.targets.length > 0
                      ? ` on ${group.targets.slice(0, 3).join(", ")}`
                      : ""}
                    {group.targets.length > 3 ? ` and ${group.targets.length - 3} more` : ""}
                    {group.cves.length > 0 ? ` · ${group.cves.slice(0, 3).join(", ")}` : ""}
                  </small>
                </span>
                {group.under_attack && (
                  <span className="vuln-flag vuln-flag-attack">
                    <Radio size={12} /> Being attacked
                  </span>
                )}
                {((group.steps && group.steps.length > 0) || group.snippets) && (
                  <button
                    type="button"
                    className="link-button vuln-job-toggle"
                    data-testid={`job-toggle-${group.key}`}
                    onClick={() =>
                      setOpenJob(openJob === group.key ? null : group.key)
                    }
                  >
                    {openJob === group.key ? "Hide steps" : "How to fix"}
                  </button>
                )}
                {openJob === group.key && (
                  <div className="vuln-job" data-testid={`job-${group.key}`}>
                    {group.items && group.items.length > 1 && (
                      <ul className="vuln-job-items">
                        {group.items.map((item, i) => (
                          <li key={`${item.title}-${item.target}-${i}`}>
                            {item.title}
                            {item.target ? ` · ${item.target}` : ""}
                          </li>
                        ))}
                      </ul>
                    )}
                    {group.steps && (
                      <ol className="vuln-job-steps">
                        {group.steps.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ol>
                    )}
                    {group.snippets && (
                      <div className="vuln-job-snippets">
                        <div className="vuln-job-tabs">
                          {Object.keys(group.snippets).map((name) => (
                            <button
                              key={name}
                              type="button"
                              className={
                                snippetTab === name ? "active" : ""
                              }
                              onClick={() => setSnippetTab(name)}
                            >
                              {name}
                            </button>
                          ))}
                        </div>
                        <pre>{group.snippets[snippetTab] ?? Object.values(group.snippets)[0]}</pre>
                        <button
                          type="button"
                          className="link-button"
                          onClick={() =>
                            navigator.clipboard?.writeText(
                              group.snippets?.[snippetTab] ?? "",
                            )
                          }
                        >
                          Copy
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </li>
            ))}
          </ol>
        </section>
      )}

      {hardening.length > 0 && (
        <section className="panel" data-testid="hardening-panel">
          <div className="panel-heading">
            <div>
              <h2>Hardening suggestions ({hardening.reduce((n, g) => n + g.findings, 0)})</h2>
              <p>
                These are not vulnerabilities. Nothing here lets an attacker in
                by itself; they are best-practice settings that make an attack
                harder. Do them when it suits you.
              </p>
            </div>
            <button
              type="button"
              className="link-button"
              onClick={() => setShowHardening(!showHardening)}
            >
              {showHardening ? "Hide" : "Show"}
            </button>
          </div>
          {showHardening && (
            <ul className="vuln-job-items">
              {hardening.map((group) => (
                <li key={group.key}>
                  <strong>{group.action}</strong>
                  {group.targets.length > 0 ? ` · ${group.targets.join(", ")}` : ""}
                  {group.snippets && (
                    <div className="vuln-job-snippets">
                      <div className="vuln-job-tabs">
                        {Object.keys(group.snippets).map((name) => (
                          <button
                            key={name}
                            type="button"
                            className={snippetTab === name ? "active" : ""}
                            onClick={() => setSnippetTab(name)}
                          >
                            {name}
                          </button>
                        ))}
                      </div>
                      <pre>{group.snippets[snippetTab] ?? Object.values(group.snippets)[0]}</pre>
                    </div>
                  )}
                  {!group.snippets && group.steps && (
                    <pre className="ds-code">{group.steps.join("\n")}</pre>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      <section className="panel vuln-targets">
        <div className="panel-heading">
          <div>
            <h2>What SEER is assessing</h2>
            <p>
              Web applications and their APIs, machines on the network, and devices running
              the agent. SEER checks all of them itself; reports from other scanners can be
              imported as well.
            </p>
          </div>
          {isAdmin && (
            <div className="vuln-header-actions">
              <button
                type="button"
                className="secondary-button"
                disabled={busy === "add"}
                onClick={() => importInput.current?.click()}
                title="Already run Nessus, Trivy or OWASP ZAP? Upload its report and SEER will score it against what is being attacked."
              >
                <Upload size={14} />
                Import a scanner report
              </button>
              <input
                ref={importInput}
                type="file"
                accept=".nessus,.xml,.json"
                hidden
                onChange={importReport}
              />
              <button
                type="button"
                className="secondary-button"
                disabled={busy === "add"}
                onClick={() => codeInput.current?.click()}
                title="Upload a zip of a repository. SEER reads the source for injection, missing authorization, committed keys and vulnerable dependencies."
              >
                <FileCode size={14} />
                Check an application's code
              </button>
              <input
                ref={codeInput}
                type="file"
                accept=".zip"
                hidden
                onChange={uploadCode}
              />
              <button type="button" className="primary-button" onClick={() => setAdding(!adding)}>
                <Plus size={14} />
                Add something to check
              </button>
            </div>
          )}
        </div>

        {templates && (
          <p className="vuln-templates" data-testid="template-status">
            Detection templates: {templates.runnable.toLocaleString()} checks ({templates.label}
            {templates.custom ? `, ${templates.custom} of your own` : ""}).
            {templates.fetched_at
              ? ` Last updated ${new Date(templates.fetched_at).toLocaleString()}.`
              : " Refreshed daily once this server can reach the internet."}
            {templates.updating && " Updating…"}
            {!templates.updating && templates.last_error && ` ${templates.last_error}`}
            {isAdmin && !templates.updating && (
              <button type="button" className="link-button" onClick={updateTemplates}>
                Update templates
              </button>
            )}
          </p>
        )}

        {engines && (
          <p className="vuln-templates vuln-engines" data-testid="engine-status">
            External engines:{" "}
            <strong>Nmap</strong> {engines.nmap.available ? "in use" : "not installed"} for
            service identification;{" "}
            <strong>ZAP</strong>{" "}
            {engines.zap.available
              ? "in use for active scans"
              : engines.zap.configured
                ? "configured but not reachable"
                : "not configured"}
            . SEER's own scanners run either way.
          </p>
        )}

        {adding && (
          <div className="vuln-add">
            <div className="vuln-kinds">
              {KINDS.map((option) => (
                <button
                  key={option.id}
                  type="button"
                  className={`report-choice ${kind === option.id ? "report-choice-active" : ""}`}
                  onClick={() => setKind(option.id)}
                >
                  <option.icon size={15} />
                  <span>
                    <strong>{option.label}</strong>
                    <small>{option.blurb}</small>
                  </span>
                </button>
              ))}
            </div>

            <label className="vuln-field">
              <span>Name it something you will recognise</span>
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="Company website"
              />
            </label>

            {kind === "device" ? (
              <label className="vuln-field">
                <span>Which device</span>
                <select
                  value={deviceId}
                  onChange={(event) =>
                    setDeviceId(event.target.value === "" ? "" : Number(event.target.value))
                  }
                >
                  <option value="">Choose a device…</option>
                  {devices.map((device) => (
                    <option key={device.id} value={device.id}>
                      {device.name}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <label className="vuln-field">
                <span>Address</span>
                <input
                  value={address}
                  onChange={(event) => setAddress(event.target.value)}
                  placeholder={KINDS.find((option) => option.id === kind)?.placeholder}
                />
              </label>
            )}

            <label className="vuln-consent">
              <input
                type="checkbox"
                checked={owns}
                onChange={(event) => setOwns(event.target.checked)}
              />
              <span>
                My organization owns this system and I am allowed to have it checked.
                Checking something you do not own is an attack, and in most countries
                an offence.
              </span>
            </label>

            {kind === "web" && (
              <label className="vuln-consent vuln-active-optin">
                <input
                  type="checkbox"
                  checked={wantsActive}
                  disabled={!owns}
                  onChange={(event) => setWantsActive(event.target.checked)}
                />
                <span>
                  <strong>Also actively test this app for SQL injection and XSS.</strong>{" "}
                  SEER sends crafted inputs to the running application to confirm a flaw
                  is really exploitable — the deeper check a scanner like Nessus or ZAP
                  does. It changes what the app receives, so turn it on only for a system
                  you own and can afford to have probed. Leave it off for a safe,
                  read-only assessment.
                </span>
              </label>
            )}

            <div className="vuln-add-actions">
              <button
                type="button"
                className="primary-button"
                onClick={addTarget}
                disabled={busy === "add" || !name.trim() || !owns}
              >
                {busy === "add" ? "Adding…" : "Add"}
              </button>
              <button type="button" className="secondary-button" onClick={() => setAdding(false)}>
                Cancel
              </button>
            </div>
          </div>
        )}

        {targets.length === 0 ? (
          <div className="empty-state">
            <h3>Nothing is being assessed yet</h3>
            <p>
              Add your website, a server, or a device running the agent, and SEER will
              tell you what an attacker would find.
            </p>
          </div>
        ) : (
          <table className="report-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>What</th>
                <th>Address</th>
                <th>Last checked</th>
                <th className="report-number">Open</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {targets.map((target) => {
                const latest = scans.find((scan) => scan.target_id === target.id);
                const expanded = openReport === target.id;

                return (
                <React.Fragment key={target.id}>
                <tr>
                  <td>
                    <button
                      type="button"
                      className="vuln-expand"
                      onClick={() => setOpenReport(expanded ? null : target.id)}
                      title="Show what the last check did"
                    >
                      <ChevronRight
                        size={14}
                        className={expanded ? "vuln-chevron-open" : undefined}
                      />
                      {target.name}
                    </button>
                  </td>
                  <td>
                    {target.kind === "import"
                      ? "Imported scanner report"
                      : (KINDS.find((option) => option.id === target.kind)?.label ?? target.kind)}
                  </td>
                  <td>
                    {target.kind === "import"
                      ? "Uploaded file"
                      : target.address?.startsWith("code:upload:")
                        ? "Uploaded archive"
                        : target.address?.replace("code:path:", "") || "—"}
                  </td>
                  <td>{when(target.last_scan_at)}</td>
                  <td className="report-number">
                    {target.open_findings > 0 ? (
                      <span className="ui-badge ui-badge-warn">{target.open_findings}</span>
                    ) : (
                      "0"
                    )}
                  </td>
                  <td className="vuln-row-actions">
                    {target.kind !== "import" && (
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => scan(target)}
                        disabled={Boolean(scanning[target.id])}
                      >
                        <Play size={13} />
                        {scanning[target.id]
                          ? scanStage[target.id]
                            ? `${scanStage[target.id]}…`
                            : "Checking…"
                          : "Check now"}
                      </button>
                    )}
                    {isAdmin && target.kind !== "import" && (
                      <button
                        type="button"
                        className={`secondary-button ${
                          target.auto_scan ? "vuln-schedule-on" : ""
                        }`}
                        onClick={() => toggleSchedule(target)}
                        title={
                          target.auto_scan
                            ? `Checked every ${target.scan_interval_hours}h; click to stop`
                            : "Check this automatically every night"
                        }
                      >
                        <CalendarClock size={13} />
                        {target.auto_scan ? "Nightly" : "Off"}
                      </button>
                    )}
                    {isAdmin &&
                      (target.kind === "web" ||
                        target.kind === "network" ||
                        target.kind === "device") && (
                      <button
                        type="button"
                        className={`secondary-button ${
                          target.credentials?.web_login || target.credentials?.ssh
                            ? "vuln-schedule-on"
                            : ""
                        }`}
                        onClick={() =>
                          setOpenCreds(openCreds === target.id ? null : target.id)
                        }
                        title={
                          target.kind === "web"
                            ? "Give SEER a login so it scans the signed-in pages"
                            : "Give SEER SSH access to read installed packages"
                        }
                      >
                        <KeyRound size={13} />
                        {target.credentials?.web_login || target.credentials?.ssh
                          ? "Credentials set"
                          : "Add credentials"}
                      </button>
                    )}
                    {isAdmin && (
                      <button
                        type="button"
                        className="icon-button"
                        title="Stop assessing this"
                        onClick={() => remove(target)}
                      >
                        <Trash2 size={15} />
                      </button>
                    )}
                  </td>
                </tr>

                {openCreds === target.id && (
                  <tr className="vuln-report-row">
                    <td colSpan={6}>
                      <CredentialsEditor
                        target={target}
                        onSaved={() => {
                          setOpenCreds(null);
                          setNotice(`Credentials saved for ${target.name}.`);
                          void load();
                        }}
                        onError={(message) => setError(message)}
                      />
                    </td>
                  </tr>
                )}

                {expanded && (
                  <tr className="vuln-report-row">
                    <td colSpan={6}>
                      <ScanReport scan={latest} target={target} />
                    </td>
                  </tr>
                )}
                </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>What needs fixing</h2>
            <p>Worst first. Open one to see exactly what to change.</p>
          </div>
          <div className="vuln-tally">
            {byBand
              .filter((row) => row.count > 0)
              .map((row) => (
                <span key={row.band} className={`risk-chip ${row.className}`}>
                  {row.count} {row.label}
                </span>
              ))}
          </div>
        </div>

        {attacked.length > 0 && (
          <div className="vuln-attacked">
            <Flame size={16} />
            <div>
              <strong>
                {attacked.length === 1
                  ? "One weakness is being attacked right now"
                  : `${attacked.length} weaknesses are being attacked right now`}
              </strong>
              <span>
                SEER has seen activity against {attacked.length === 1 ? "this" : "these"} in
                the last seven days and has raised an alert, so the people on your
                notification list have been told.
              </span>
            </div>
          </div>
        )}

        {findings.length === 0 ? (
          <div className="empty-state">
            <h3>Nothing outstanding</h3>
            <p>
              Either everything checked is in order, or nothing has been checked yet.
            </p>
          </div>
        ) : (
          <ul className="vuln-list">
            {findings.map((finding) => {
              const expanded = open === finding.id;
              const days = ageInDays(finding.first_seen_at);

              return (
                <li key={finding.id} className="vuln-item">
                  <button
                    type="button"
                    className="vuln-item-head"
                    onClick={() => setOpen(expanded ? null : finding.id)}
                  >
                    <span
                      className={`risk-chip ${
                        BANDS[finding.risk_band]?.className ?? "risk-low"
                      }`}
                    >
                      {BANDS[finding.risk_band]?.label ?? "Planned"}
                    </span>
                    <span className="vuln-item-title">
                      <strong>{finding.title}</strong>
                      <small>
                        {targetName(finding.target_id)}
                        {` · ${severityLabel(finding.severity)}`}
                        {finding.cve ? ` · ${finding.cve}` : ""}
                        {days > 0 ? ` · open ${days} day${days === 1 ? "" : "s"}` : " · found today"}
                        {finding.due_at && new Date(finding.due_at) < new Date()
                          ? " · past its deadline"
                          : ""}
                      </small>
                    </span>
                    <span className="vuln-item-flags">
                      {finding.under_attack && (
                        <span className="vuln-flag vuln-flag-attack">
                          <Radio size={12} /> Being attacked
                        </span>
                      )}
                      {finding.exploited_in_wild && (
                        <span className="vuln-flag vuln-flag-exploited">
                          <Flame size={12} /> Exploited in the wild
                        </span>
                      )}
                    </span>
                  </button>

                  {expanded && (
                    <div className="vuln-item-body">
                      {finding.reference &&
                        (finding.reference.cve ||
                          finding.reference.cwe ||
                          finding.reference.owasp) && (
                          <p className="vuln-reference" data-testid="finding-reference">
                            <strong>Known weakness:</strong>{" "}
                            {[
                              finding.reference.cve,
                              finding.reference.cwe
                                ? `${finding.reference.cwe}${
                                    finding.reference.cwe_name
                                      ? ` (${finding.reference.cwe_name})`
                                      : ""
                                  }`
                                : null,
                              finding.reference.owasp,
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </p>
                        )}
                      {finding.risk_reasons.length > 0 && (
                        <>
                          <h4>Why this is {BANDS[finding.risk_band]?.label.toLowerCase()}</h4>
                          <ul className="vuln-reasons">
                            {finding.risk_reasons.map((reason, index) => (
                              <li key={index}>{reason}</li>
                            ))}
                          </ul>
                        </>
                      )}

                      <h4>Why it matters</h4>
                      <p>{finding.impact}</p>

                      <h4>How to fix it</h4>
                      <pre className="ds-code">{finding.remediation}</pre>

                      {finding.evidence && (
                        <>
                          <h4>What SEER saw</h4>
                          <p className="vuln-evidence">{finding.evidence}</p>
                        </>
                      )}

                      <div className="vuln-item-actions">
                        {finding.verifiable ? (
                          <span className="vuln-hint">
                            <Check size={13} /> Once fixed, check again and SEER will close this
                            itself.
                          </span>
                        ) : (
                          <span className="vuln-hint">
                            After updating, this closes when the agent next reports what is
                            installed.
                          </span>
                        )}

                        <span className="vuln-item-buttons">
                          <button
                            type="button"
                            className="secondary-button"
                            onClick={() => notFound(finding)}
                          >
                            Not a real problem
                          </button>
                          {isAdmin && (
                            <button
                              type="button"
                              className="secondary-button"
                              onClick={() => accept(finding)}
                            >
                              Accept this risk
                            </button>
                          )}
                        </span>
                      </div>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
