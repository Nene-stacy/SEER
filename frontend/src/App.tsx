
import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  BarChart3,
  Bell,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock3,
  FileBarChart,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  RefreshCw,
  Settings,
  ListOrdered,
  ShieldAlert,
  ShieldCheck,
  ScanSearch,
  Users,
  Workflow,
  X,
  Network,
} from "lucide-react";

import {
  api,
  setAccessToken,
  type Alert,
  type AlertStats,
  type User,
} from "./lib/api";

import AlertsPage, { type AlertView } from "./pages/Alerts";
import DataSourcesPage from "./pages/DataSources";
import EventsPage from "./pages/Events";
import IncidentsPage from "./pages/Incidents";
import InvestigationsPage from "./pages/Investigations";
import ResponseManagementPage from "./pages/ResponseManagement";
import SetPassword from "./components/SetPassword";
import ThemeToggle from "./components/ThemeToggle";
import { printInLightTheme } from "./lib/theme";
import PlaybooksPage from "./pages/Playbooks";
import ReportsPage from "./pages/Reports";
import VulnerabilitiesPage from "./pages/Vulnerabilities";
import ResponsePoliciesPage from "./pages/ResponsePolicies";
import SettingsPage from "./pages/Settings";
import UsersPage from "./pages/Users";
import { soc } from "./lib/soc";

import "./App.css";
import SeerLogo from "./components/SeerLogo";

type Page =
  | "Overview"
  | "Events"
  | "Alerts"
  | "Incidents"
  | "Investigations"
  | "Response Management"
  | "Response Policies"
  | "Playbooks"
  | "Reports"
  | "Vulnerability Scanner"
  | "Data Sources"
  | "Users & Organizations"
  | "Settings";

const navigation = [
  {
    heading: "MONITOR",
    items: [
      { name: "Overview", icon: LayoutDashboard },
      { name: "Events", icon: Activity },
      { name: "Alerts", icon: Bell },
      { name: "Incidents", icon: ShieldAlert },
    ],
  },
  {
    heading: "INVESTIGATE",
    items: [
      { name: "Investigations", icon: FileSearch },
      { name: "Response Management", icon: Workflow },
      { name: "Response Policies", icon: ShieldCheck },
      { name: "Playbooks", icon: ListOrdered },
      { name: "Reports", icon: FileBarChart },
    ],
  },
  {
    // Its own section: everything above is about an attack that is
    // already happening, and this is about the weaknesses that let one
    // in. Governance and compliance will join it here.
    heading: "VULNERABILITY MANAGEMENT",
    items: [
      { name: "Vulnerability Scanner", icon: ScanSearch },
    ],
  },
  {
    heading: "ADMINISTRATION",
    items: [
      { name: "Data Sources", icon: Network },
      { name: "Users & Organizations", icon: Users },
      { name: "Settings", icon: Settings },
    ],
  },
];

const pageDescriptions: Record<Page, string> = {
  Overview: "Monitor your organization's security posture.",
  Events: "Explore and investigate collected security events.",
  Alerts: "Review and manage detected security alerts.",
  Incidents: "Track and manage security incidents.",
  Investigations: "Examine suspicious activity and investigation findings.",
  "Response Management": "Review, approve and execute response actions.",
  "Response Policies": "Manage your organization's automated response policies.",
  Playbooks:
    "Several response actions in order, then a check on whether the attack stopped.",
  "Vulnerability Scanner":
    "What is weak across your web apps, servers and network, ordered by what actually puts you at risk.",
  Reports:
    "What happened over a period, ready to read, print or hand to someone else.",
  "Data Sources":
    "Connect the servers, endpoints, firewalls, web apps and email systems SEER monitors.",
  "Users & Organizations": "Manage users and organization access.",
  Settings: "Configure your SEER environment.",
};

function severityLabel(value: number) {
  if (value >= 5) return "Critical";
  if (value >= 4) return "High";
  if (value >= 3) return "Medium";
  if (value >= 2) return "Low";
  return "Informational";
}

function formatDate(value: string) {
  if (!value) return "—";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString();
}

/** 950 -> "950", 1727 -> "1.7k", 25300 -> "25k", 2100000 -> "2.1M". */
function compactCount(value: number): string {
  if (value < 1000) return String(value);
  if (value < 10_000) return `${(Math.floor(value / 100) / 10).toString()}k`;
  if (value < 1_000_000) return `${Math.floor(value / 1000)}k`;
  return `${(Math.floor(value / 100_000) / 10).toString()}M`;
}

export default function App() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [user, setUser] = useState<User | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  // True totals for the dashboard, counted in the database. The `alerts`
  // list above is only the most recent page, so it is used for the recent
  // table, never for the counts.
  const [alertStats, setAlertStats] = useState<AlertStats | null>(null);
  const [activePage, setActivePage] = useState<Page>("Overview");

  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [organizationName, setOrganizationName] = useState("");
  const [pendingApprovals, setPendingApprovals] = useState(0);
  // Events in the last 24 hours, for the sidebar. Null until first counted.
  const [recentEvents, setRecentEvents] = useState<number | null>(null);
  // Bumped on every menu click, so clicking the current page reloads it.
  const [pageKey, setPageKey] = useState(0);
  // What the Alerts page should show when opened from the Overview.
  const [alertView, setAlertView] = useState<AlertView | undefined>(undefined);

  const canWrite = user?.role === "ORG_ADMIN" || user?.role === "ANALYST";
  const isAdmin = user?.role === "ORG_ADMIN";
  const updatePending = useCallback((count: number) => setPendingApprovals(count), []);

  // Organization name and pending approvals for the sidebar.
  useEffect(() => {
    if (!user) return;

    soc.organization().then((org) => setOrganizationName(org.name)).catch(() => undefined);
    soc
      .responses({ status: "PENDING_APPROVAL" })
      .then((rows) => setPendingApprovals(rows.length))
      .catch(() => undefined);
  }, [user]);

  // The Events badge: what arrived in the last day, without routine syslog,
  // matching what the Events page shows by default. Counted again every
  // minute and whenever the page changes, so it keeps moving as logs arrive.
  useEffect(() => {
    if (!user) return;

    const count = () =>
      api
        .getEvents({ hours: 24, exclude_event_type: "syslog", limit: 1 })
        .then((result) => setRecentEvents(result.total))
        .catch(() => undefined);

    void count();
    const timer = window.setInterval(count, 60_000);

    return () => window.clearInterval(timer);
  }, [user, pageKey]);

  // From the Overview straight into the list behind a number.
  function showAlerts(view?: AlertView) {
    setAlertView(view);
    setActivePage("Alerts");
    setPageKey((key) => key + 1);
    window.scrollTo({ top: 0 });
  }

  function openPage(page: Page) {
    setAlertView(undefined);
    setActivePage(page);
    setPageKey((key) => key + 1);
    window.scrollTo({ top: 0 });
  }

  async function loadAlerts() {
    setRefreshing(true);
    setError("");

    try {
      const [results, stats] = await Promise.all([
        api.getAlerts(),
        api.getAlertStats().catch(() => null),
      ]);
      setAlerts(results);
      if (stats) setAlertStats(stats);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unable to load alerts."
      );
    } finally {
      setRefreshing(false);
    }
  }

  // An invitation or reset link opens SEER at /accept-invite?token=... or
  // /reset-password?token=... . Read once at start-up: there is no router,
  // and these are the only paths that mean anything before signing in.
  const [linkScreen, setLinkScreen] = useState(() => {
    const path = window.location.pathname.replace(/\/+$/, "");
    const token = new URLSearchParams(window.location.search).get("token") ?? "";

    if (!token) return null;
    if (path.endsWith("/accept-invite")) return { mode: "invite" as const, token };
    if (path.endsWith("/reset-password")) return { mode: "reset" as const, token };

    return null;
  });

  // Creating an account. /app/signup (the landing page's "Create account")
  // opens straight on the form; the sign-in form links to it as well.
  const [signingUp, setSigningUp] = useState(() =>
    window.location.pathname.replace(/\/+$/, "").endsWith("/signup"),
  );
  const [signupOpen, setSignupOpen] = useState<boolean | null>(null);
  const [firstInstall, setFirstInstall] = useState(false);
  const [newOrganizationName, setNewOrganizationName] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  useEffect(() => {
    api
      .signupStatus()
      .then((status) => {
        setSignupOpen(status.open);
        setFirstInstall(status.first_install);
      })
      // An older backend without sign-up: treat it as closed.
      .catch(() => setSignupOpen(false));
  }, []);

  function showSignIn() {
    setSigningUp(false);
    setError("");
    window.history.replaceState({}, "", "/app/");
  }

  function showSignup() {
    setSigningUp(true);
    setError("");
    window.history.replaceState({}, "", "/app/signup");
  }

  async function handleSignup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");

    if (password !== confirmPassword) {
      setError("The two passwords do not match.");
      return;
    }

    setLoading(true);

    try {
      const result = await api.signup(newOrganizationName.trim(), username.trim(), password);
      window.history.replaceState({}, "", "/app/");
      setSigningUp(false);
      setConfirmPassword("");
      await finishSignIn(result.access_token ?? null);
      setNotice(
        "Your organization is ready. Start by adding a data source or a " +
          "scan target, and invite your team from Settings.",
      );
    } catch (err) {
      setAccessToken(null);
      setError(err instanceof Error ? err.message : "Unable to create the account.");
    } finally {
      setLoading(false);
    }
  }

  const [resetSent, setResetSent] = useState(false);
  const [challenge, setChallenge] = useState("");
  const [twoFactorCode, setTwoFactorCode] = useState("");
  const [notice, setNotice] = useState("");

  // Anything printed from SEER comes out on light paper.
  useEffect(() => printInLightTheme(), []);

  async function requestReset() {
    setError("");

    if (!username.trim()) {
      setError("Enter your email address first, then choose 'Forgot your password?'.");
      return;
    }

    try {
      await soc.forgotPassword(username.trim());
    } catch {
      // Deliberately ignored. The server answers the same way whether or
      // not the address exists, and the message below says the same, so
      // this form cannot be used to find out who has an account.
    }

    setResetSent(true);
  }

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      const result = await api.login(username, password);

      // An account with an authenticator app gets a challenge rather
      // than a session: the password was right, nothing more.
      if (result.two_factor_required && result.challenge) {
        setChallenge(result.challenge);
        setLoading(false);
        return;
      }

      await finishSignIn(result.access_token ?? null);
    } catch (err) {
      setAccessToken(null);
      setUser(null);
      setAlerts([]);
      setAlertStats(null);

      setError(
        err instanceof Error ? err.message : "Unable to sign in."
      );
    } finally {
      setLoading(false);
    }
  }

  async function finishSignIn(token: string | null) {
    setAccessToken(token);

    const currentUser = await api.getMe();
    setUser(currentUser);
    const [alertRows, stats] = await Promise.all([
      api.getAlerts(),
      api.getAlertStats().catch(() => null),
    ]);
    setAlerts(alertRows);
    if (stats) setAlertStats(stats);
    setChallenge("");
    setTwoFactorCode("");
  }

  async function handleTwoFactor(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      const result = await api.completeTwoFactorLogin(challenge, twoFactorCode);
      await finishSignIn(result.access_token ?? null);

      if (typeof result.backup_codes_remaining === "number") {
        setNotice(
          `Signed in with a backup code. ${result.backup_codes_remaining} left — ` +
            "generate new ones from Settings when they run low.",
        );
      }
    } catch (err) {
      setAccessToken(null);
      setTwoFactorCode("");
      setError(err instanceof Error ? err.message : "That code was not accepted.");
    } finally {
      setLoading(false);
    }
  }

  function handleLogout() {
    setAccessToken(null);
    setUser(null);
    setAlerts([]);
    setAlertStats(null);
    setPassword("");
    setActivePage("Overview");
    setError("");
  }

  const openAlerts = alerts.filter(
    (alert) => alert.status?.toUpperCase() === "OPEN"
  );

  const highAlerts = alerts.filter(
    (alert) => alert.severity >= 4
  );

  // Dashboard numbers come from the database-wide stats when they loaded, so
  // they reflect every alert, not just the most recent page. They fall back
  // to the retrieved list only if the stats call failed.
  const totalAlertCount = alertStats?.total ?? alerts.length;
  const openCount = alertStats?.open ?? openAlerts.length;
  const highCount = alertStats
    ? (alertStats.by_severity["4"] ?? 0) + (alertStats.by_severity["5"] ?? 0)
    : highAlerts.length;
  const sourceCount = alertStats?.sources ?? new Set(alerts.map((a) => a.source)).size;
  const topSource = Object.keys(alertStats?.by_source ?? {})[0];
  const acknowledgedCount =
    alertStats?.acknowledged ??
    alerts.filter((a) => a.status?.toUpperCase() === "ACKNOWLEDGED").length;
  const resolvedCount =
    alertStats?.resolved ??
    alerts.filter((a) => a.status?.toUpperCase() === "RESOLVED").length;

  const severityCounts = [5, 4, 3, 2, 1].map((severity) => ({
    severity,
    label: severityLabel(severity),
    count: alertStats
      ? alertStats.by_severity[String(severity)] ?? 0
      : alerts.filter((alert) => alert.severity === severity).length,
  }));

  if (linkScreen) {
    return (
      <SetPassword
        mode={linkScreen.mode}
        token={linkScreen.token}
        onDone={() => {
          // Clear the token from the address bar so a refresh or a shared
          // screenshot does not carry a used link around.
          window.history.replaceState({}, "", "/app/");
          setLinkScreen(null);
        }}
      />
    );
  }

  if (!user) {
    return (
      <div className="login-screen">
        <div className="auth-theme-toggle">
          <ThemeToggle />
        </div>

        {challenge ? (
          <form className="login-panel" onSubmit={handleTwoFactor}>
            <div className="login-brand">
              <div className="brand-symbol">
                <SeerLogo size={32} />
              </div>
              <div>
                <h1>SEER</h1>
                <span>SECURITY OPERATIONS</span>
              </div>
            </div>

            <p className="login-intro">
              Enter the six-digit code from your authenticator app. If you cannot
              reach your phone, one of your backup codes works instead.
            </p>

            <label htmlFor="two-factor-code">Code</label>
            <input
              id="two-factor-code"
              value={twoFactorCode}
              onChange={(event) => setTwoFactorCode(event.target.value)}
              placeholder="123456"
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              required
            />

            {error && <p className="login-error">{error}</p>}

            <button type="submit" className="primary-button" disabled={loading}>
              {loading ? "Checking…" : "Continue"}
            </button>

            <button
              type="button"
              className="link-button"
              onClick={() => {
                setChallenge("");
                setTwoFactorCode("");
                setError("");
              }}
            >
              Start again
            </button>
          </form>
        ) : signingUp ? (
          <form className="login-panel" onSubmit={handleSignup}>
            <div className="login-brand">
              <div className="brand-symbol">
                <SeerLogo size={32} />
              </div>
              <div>
                <h1>SEER</h1>
                <span>SECURITY OPERATIONS</span>
              </div>
            </div>

            <div className="login-heading">
              <h2>{signupOpen === false ? "New accounts are by invitation" : "Create your account"}</h2>
              {signupOpen !== false && (
                <p>
                  {firstInstall
                    ? "Set up your organization. You will be its administrator and can invite your team afterwards."
                    : "Set up a new organization on this SEER. You will be its administrator."}
                </p>
              )}
            </div>

            {signupOpen === false ? (
              <p className="login-intro">
                This SEER does not take new sign-ups. Ask whoever runs it to
                invite you, or sign in if you already have an account.
              </p>
            ) : (
              <>
                <label htmlFor="organization-name">Organization name</label>
                <input
                  id="organization-name"
                  value={newOrganizationName}
                  onChange={(event) => setNewOrganizationName(event.target.value)}
                  autoComplete="organization"
                  placeholder="e.g. Acme Ltd"
                  maxLength={120}
                  required
                />

                <label htmlFor="signup-email">Your work email</label>
                <input
                  id="signup-email"
                  type="email"
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  autoComplete="email"
                  placeholder="you@company.com"
                  required
                />

                <label htmlFor="signup-password">Password</label>
                <input
                  id="signup-password"
                  type="password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  autoComplete="new-password"
                  placeholder="At least 12 characters"
                  minLength={12}
                  required
                />

                <label htmlFor="signup-confirm">Confirm password</label>
                <input
                  id="signup-confirm"
                  type="password"
                  value={confirmPassword}
                  onChange={(event) => setConfirmPassword(event.target.value)}
                  autoComplete="new-password"
                  placeholder="Type it again"
                  minLength={12}
                  required
                />

                {error && <div className="error-message">{error}</div>}

                <button
                  className="primary-button login-button"
                  disabled={loading || signupOpen === null}
                >
                  {loading ? "Creating your account..." : "Create account"}
                </button>
              </>
            )}

            <button type="button" className="link-button" onClick={showSignIn}>
              Already have an account? Sign in
            </button>

            <p className="login-footer">
              SEER · Security monitoring and response
            </p>
          </form>
        ) : (
        <form className="login-panel" onSubmit={handleLogin}>
          <div className="login-brand">
            <div className="brand-symbol">
              <SeerLogo size={32} />
            </div>
            <div>
              <h1>SEER</h1>
              <span>SECURITY OPERATIONS</span>
            </div>
          </div>

          <div className="login-heading">
            <h2>Welcome back</h2>
            <p>Sign in to access your security operations platform.</p>
          </div>

          <label htmlFor="username">Email / Username</label>
          <input
            id="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            autoComplete="username"
            placeholder="Enter your username"
            required
          />

          <label htmlFor="password">Password</label>
          <input
            id="password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            placeholder="Enter your password"
            required
          />

          {error && <div className="error-message">{error}</div>}

          <button className="primary-button login-button" disabled={loading}>
            {loading ? "Signing in..." : "Sign in"}
          </button>

          {resetSent ? (
            <p className="ui-muted">
              If that address has a SEER account, a reset link is on its way. It
              expires in an hour.
            </p>
          ) : (
            <button type="button" className="link-button" onClick={() => void requestReset()}>
              Forgot your password?
            </button>
          )}

          {signupOpen && (
            <button type="button" className="link-button" onClick={showSignup}>
              {firstInstall
                ? "First time here? Create your organization's account"
                : "New to SEER? Create an account"}
            </button>
          )}

          <p className="login-footer">
            SEER · Security monitoring and response
          </p>
        </form>
        )}
      </div>
    );
  }

  return (
    <div className="seer-app">
      {sidebarOpen && (
        <button
          className="mobile-overlay"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation"
        />
      )}

      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-symbol">
            <SeerLogo size={28} />
          </div>
          <div>
            <h1>SEER</h1>
            <span>SECURITY OPERATIONS</span>
          </div>
          <button
            className="mobile-close"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X size={19} />
          </button>
        </div>

        <div className="organization-switcher">
          <div className="org-icon">
            <ShieldCheck size={18} />
          </div>
          <div className="org-details">
            <strong>{organizationName || "Organization"}</strong>
            <span>Security workspace</span>
          </div>
          <ChevronDown size={15} />
        </div>

        <nav className="sidebar-navigation">
          {navigation.map((group) => (
            <div className="nav-group" key={group.heading}>
              <p className="nav-heading">{group.heading}</p>

              {group.items.map((item) => {
                const Icon = item.icon;
                const selected = activePage === item.name;

                return (
                  <button
                    key={item.name}
                    className={`nav-item ${selected ? "nav-item-active" : ""}`}
                    onClick={() => {
                      setActivePage(item.name as Page);
                      setAlertView(undefined);
                      setPageKey((key) => key + 1);
                      void loadAlerts();
                      setSidebarOpen(false);
                    }}
                  >
                    <Icon size={18} strokeWidth={1.8} />
                    <span>{item.name}</span>

                    {item.name === "Events" && recentEvents !== null && recentEvents > 0 && (
                      <span
                        className="nav-count nav-count-muted"
                        title={`${recentEvents.toLocaleString()} events in the last 24 hours`}
                        aria-label={`${recentEvents.toLocaleString()} events in the last 24 hours`}
                      >
                        {compactCount(recentEvents)}
                      </span>
                    )}

                    {item.name === "Alerts" && openCount > 0 && (
                      <span className="nav-count">{openCount}</span>
                    )}

                    {item.name === "Response Management" && pendingApprovals > 0 && (
                      <span className="nav-count nav-count-warn" title="Waiting for approval">
                        {pendingApprovals}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="connection-indicator">
            <span className="connection-dot" />
            Backend connected
          </div>
          <div className="sidebar-version">SEER · Security platform</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={21} />
            </button>
            <div className="breadcrumb">
              <span>SEER</span>
              <span className="breadcrumb-separator">/</span>
              <strong>{activePage}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className="user-details">
              <div className="user-avatar">
                {user.email.charAt(0).toUpperCase()}
              </div>
              <div className="user-text">
                <strong>{user.email}</strong>
                <span>{user.role}</span>
              </div>
            </div>

            <ThemeToggle />

            <button
              className="icon-button"
              onClick={handleLogout}
              title="Sign out"
            >
              <LogOut size={18} />
            </button>
          </div>
        </header>

        <div className="page-content">
          {notice && (
            <div className="vuln-gap no-print">
              <AlertTriangle size={15} />
              <span>{notice}</span>
              <button type="button" className="link-button" onClick={() => setNotice("")}>
                Dismiss
              </button>
            </div>
          )}

          <div className="page-heading">
            <div>
              <p className="eyebrow">SECURITY OPERATIONS CENTER</p>
              <h2>{activePage}</h2>
              <p className="page-description">
                {pageDescriptions[activePage]}
              </p>
            </div>

            <button
              className="secondary-button"
              onClick={loadAlerts}
              disabled={refreshing}
            >
              <RefreshCw
                size={15}
                className={refreshing ? "spin" : ""}
              />
              Refresh data
            </button>
          </div>

          {error && (
            <div className="error-banner">
              <AlertCircle size={17} />
              {error}
            </div>
          )}

          {activePage === "Overview" && (
            <>
              <section className="metric-grid">
                <MetricCard
                  icon={<Bell size={19} />}
                  label="Total alerts"
                  value={totalAlertCount}
                  note="All alerts in SEER"
                  onOpen={() => showAlerts()}
                />

                <MetricCard
                  icon={<AlertTriangle size={19} />}
                  label="Open alerts"
                  value={openCount}
                  note="Currently awaiting review"
                  accent="warning"
                  onOpen={() => showAlerts({ status: "OPEN" })}
                />

                <MetricCard
                  icon={<ShieldAlert size={19} />}
                  label="High / Critical"
                  value={highCount}
                  note="Severity 4 and 5"
                  accent="danger"
                  onOpen={() => showAlerts({ min_severity: 4 })}
                />

                <MetricCard
                  icon={<Network size={19} />}
                  label="Alert sources"
                  value={sourceCount}
                  note={topSource ? `Most from ${topSource}` : "Distinct reporting sources"}
                  onOpen={() => showAlerts(topSource ? { source: topSource } : undefined)}
                />

                <MetricCard
                  icon={<Activity size={19} />}
                  label="Events (24 h)"
                  value={recentEvents ?? 0}
                  note="Logs received in the last day"
                  onOpen={() => openPage("Events")}
                />
              </section>

              <section className="overview-grid">
                <div className="panel severity-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Alert severity</h3>
                      <p>Distribution across all alerts</p>
                    </div>
                    <BarChart3 size={19} />
                  </div>

                  <div className="severity-list">
                    {severityCounts.map((item) => {
                      const percentage = totalAlertCount
                        ? (item.count / totalAlertCount) * 100
                        : 0;

                      return (
                        <button
                          type="button"
                          className="severity-row overview-link"
                          key={item.severity}
                          onClick={() => showAlerts({ severity: item.severity })}
                          aria-label={`${item.count} ${item.label} alerts. Open them.`}
                        >
                          <div className="severity-label">
                            <span className={`severity-dot severity-${item.severity}`} />
                            <span>{item.label}</span>
                          </div>

                          <div className="severity-track">
                            <div
                              className={`severity-fill severity-fill-${item.severity}`}
                              style={{ width: `${percentage}%` }}
                            />
                          </div>

                          <strong>{item.count}</strong>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="panel status-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Alert status</h3>
                      <p>Current alert lifecycle status</p>
                    </div>
                    <Activity size={19} />
                  </div>

                  <div className="status-summary">
                    <button
                      type="button"
                      className="status-number overview-link"
                      onClick={() => showAlerts({ status: "OPEN" })}
                    >
                      <strong>{openCount}</strong>
                      <span>Open</span>
                    </button>
                    <button
                      type="button"
                      className="status-number overview-link"
                      onClick={() => showAlerts({ status: "ACKNOWLEDGED" })}
                    >
                      <strong>{acknowledgedCount}</strong>
                      <span>Acknowledged</span>
                    </button>
                    <button
                      type="button"
                      className="status-number overview-link"
                      onClick={() => showAlerts({ status: "RESOLVED" })}
                    >
                      <strong>{resolvedCount}</strong>
                      <span>Resolved</span>
                    </button>
                  </div>

                  <div className="status-note">
                    <Clock3 size={15} />
                    Counted across all alerts in SEER.
                  </div>
                </div>
              </section>

              <section className="panel recent-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Recent alerts</h3>
                    <p>Latest alerts returned by your SEER backend</p>
                  </div>
                  <button
                    className="text-button"
                    onClick={() => showAlerts()}
                  >
                    View all alerts
                  </button>
                </div>

                <AlertTable alerts={alerts.slice(0, 8)} onOpen={(id) => showAlerts({ openId: id })} />
              </section>
            </>
          )}

          <div key={pageKey} className="page-body">
          {activePage === "Alerts" && (
            <AlertsPage
              canWrite={canWrite}
              isAdmin={isAdmin}
              initial={alertView}
              onChanged={() => void loadAlerts()}
            />
          )}

          {activePage === "Incidents" && <IncidentsPage canWrite={canWrite} />}

          {activePage === "Investigations" && (
            <InvestigationsPage canWrite={canWrite} onChanged={() => void loadAlerts()} />
          )}

          {activePage === "Response Management" && (
            <ResponseManagementPage
              canWrite={canWrite}
              currentUserId={user.id}
              onPendingCount={updatePending}
            />
          )}

          {activePage === "Response Policies" && <ResponsePoliciesPage isAdmin={isAdmin} />}
          {activePage === "Playbooks" && <PlaybooksPage isAdmin={isAdmin} />}
          {activePage === "Vulnerability Scanner" && (
            <VulnerabilitiesPage isAdmin={isAdmin} />
          )}
          {activePage === "Reports" && <ReportsPage />}

          {activePage === "Users & Organizations" && (
            <UsersPage isAdmin={isAdmin} currentUserId={user.id} />
          )}

          {activePage === "Settings" && <SettingsPage isAdmin={isAdmin} />}

          {activePage === "Events" && <EventsPage />}

          {activePage === "Data Sources" && (
            <DataSourcesPage
              isAdmin={user.role === "ORG_ADMIN"}
              onOpenAlerts={() => {
                setActivePage("Alerts");
                void loadAlerts();
              }}
            />
          )}
          </div>

          <footer className="page-footer">
            <span>SEER Security Operations</span>
            <span>Authenticated · Organization ID {user.organization_id}</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function MetricCard({
  icon,
  label,
  value,
  note,
  accent = "",
  onOpen,
}: {
  icon: React.ReactNode;
  label: string;
  value: number;
  note: string;
  accent?: string;
  /** Opens the list behind the number. */
  onOpen?: () => void;
}) {
  const body = (
    <>
      <div className={`metric-icon ${accent}`}>{icon}</div>
      <p>{label}</p>
      <strong>{value.toLocaleString()}</strong>
      <span>{note}</span>
    </>
  );

  if (!onOpen) return <div className="metric-card">{body}</div>;

  return (
    <button type="button" className="metric-card metric-card-link" onClick={onOpen} aria-label={`${label}: ${value}. Open.`}>
      {body}
      <ChevronRight size={16} className="metric-card-arrow" aria-hidden="true" />
    </button>
  );
}

function AlertTable({ alerts, onOpen }: { alerts: Alert[]; onOpen?: (id: number) => void }) {
  if (alerts.length === 0) {
    return (
      <div className="empty-state">
        <CheckCircle2 size={27} />
        <strong>No alerts to display</strong>
        <span>No records match the current view.</span>
      </div>
    );
  }

  return (
    <div className="table-scroll">
      <table className="alert-table">
        <thead>
          <tr>
            <th>Alert</th>
            <th>Source</th>
            <th>Severity</th>
            <th>Status</th>
            <th>Detected</th>
          </tr>
        </thead>

        <tbody>
          {alerts.map((alert) => (
            <tr
              key={alert.id}
              className={onOpen ? "overview-row" : undefined}
              onClick={onOpen ? () => onOpen(alert.id) : undefined}
              tabIndex={onOpen ? 0 : undefined}
              onKeyDown={
                onOpen
                  ? (event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        onOpen(alert.id);
                      }
                    }
                  : undefined
              }
            >
              <td className="alert-title-cell">
                <strong>{alert.title}</strong>
                <span>
                  {alert.rule_name || alert.alert_type} · #{alert.id}
                </span>
              </td>
              <td>{alert.source || "—"}</td>
              <td>
                <span className={`severity-badge severity-badge-${alert.severity}`}>
                  {severityLabel(alert.severity)}
                  <span>{alert.severity}/5</span>
                </span>
              </td>
              <td>
                <span className={`status-badge status-${alert.status?.toLowerCase()}`}>
                  {alert.status}
                </span>
              </td>
              <td className="date-cell">{formatDate(alert.detected_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}