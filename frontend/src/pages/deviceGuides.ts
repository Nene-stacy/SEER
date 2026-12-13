/**
 * Setup guides for every device or tool SEER can monitor.
 *
 * Each guide is filled in with the device's own key and the SEER
 * address, and ends with a real (not simulated) attack test the
 * organization can run against its own device.
 */

export interface GuideContext {
  key: string;
  origin: string; // https://seer.example.com
  host: string; // seer.example.com
  port: string; // 443
  tls: boolean;
  path: string; // /api/v1/ingest/linux_syslog
  deviceName: string;
  deviceHost: string; // the monitored device's hostname/IP, or a placeholder
  // Answers to the guide's questions, e.g. { sysmon: "installed" }.
  answers: Record<string, string>;
}

/**
 * A question asked before the steps, so the guide fits what the
 * organization already has (e.g. "Is Sysmon already installed?").
 */
export interface GuideQuestion {
  id: string;
  question: string;
  options: { value: string; label: string }[];
}

export interface GuideStep {
  title: string;
  text: string;
  code?: string;
}

export interface RealTest {
  title: string;
  where: string;
  code?: string;
  steps?: string[];
  expect: string;
  needsPortScanRule?: boolean;
}

export interface ConnectionTest {
  where: string;
  code: string;
}

export interface Guide {
  summary: string;
  questions?: GuideQuestion[];
  steps: (ctx: GuideContext) => GuideStep[];
  realTest: (ctx: GuideContext) => RealTest;
}

export interface Category {
  id: string;
  title: string;
  description: string;
}

export const CATEGORIES: Category[] = [
  {
    id: "endpoints",
    title: "Servers & computers",
    description: "Linux servers, Windows servers and workstations, Sysmon",
  },
  {
    id: "network",
    title: "Firewalls & network",
    description: "FortiGate, Sophos, UFW / iptables and other firewalls",
  },
  {
    id: "web",
    title: "Websites & web apps",
    description: "Nginx and Apache web servers, login pages, APIs",
  },
  {
    id: "email",
    title: "Email",
    description: "Microsoft 365 / Exchange Online, email gateways",
  },
  {
    id: "security_tools",
    title: "Security tools",
    description: "Existing monitoring tools such as Wazuh",
  },
  {
    id: "applications",
    title: "Custom applications",
    description: "Your own software, sending events as JSON",
  },
];

// ---------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------

function fluentBitOutput(ctx: GuideContext, caFile: string) {
  const tlsLines = ctx.tls
    ? `
    tls           On
    tls.verify    On
    tls.ca_file   ${caFile}`
    : "";

  return `[OUTPUT]
    Name          http
    Match         seer
    Host          ${ctx.host}
    Port          ${ctx.port}
    URI           ${ctx.path}
    Format        json
    Header        X-SEER-API-Key ${ctx.key}
    Retry_Limit   False${tlsLines}`;
}

function trustSeerStep(
  ctx: GuideContext,
  destination: string,
  windows = false
): GuideStep[] {
  const steps: GuideStep[] = [];

  if (ctx.tls) {
    steps.push({
      title: "Trust SEER's certificate",
      text:
        "SEER's HTTPS certificate is issued by its own Caddy authority. Export that " +
        "authority's certificate once on the SEER server, then copy the file to this " +
        `device as ${destination}. If SEER uses a public certificate (e.g. Let's ` +
        "Encrypt), skip this step and remove the tls.ca_file line below.",
      code:
        "# On the SEER server, in the SEER folder:\n" +
        "docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./seer-ca.crt" +
        (windows
          ? "\n# On this computer (administrator PowerShell), also trust it in Windows,\n" +
            "# so the connection test below works:\n" +
            `Import-Certificate -FilePath "${destination}" -CertStoreLocation Cert:\\LocalMachine\\Root`
          : ""),
    });
  }

  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ctx.host)) {
    steps.push({
      title: `Make sure the device can reach ${ctx.host}`,
      text:
        `The device must resolve ${ctx.host} to the SEER server, through your DNS or ` +
        "a hosts-file entry, and reach it on port " + ctx.port + ".",
      code: `ping ${ctx.host}`,
    });
  }

  return steps;
}

function linuxFluentBitInstall(): GuideStep {
  return {
    title: "Install Fluent Bit",
    text:
      "Fluent Bit is a small, open-source log shipper. This official script works on " +
      "Ubuntu, Debian, RHEL, Rocky, AlmaLinux and Amazon Linux.",
    code:
      "curl https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh\n" +
      "sudo mkdir -p /var/lib/fluent-bit",
  };
}

function linuxFluentBitStart(): GuideStep {
  return {
    title: "Start Fluent Bit and check it",
    text:
      "Fluent Bit now starts at boot. If the last lines show HTTP status=200 or no " +
      "errors, logs are flowing to SEER.",
    code:
      "sudo systemctl enable --now fluent-bit\n" +
      "sudo systemctl restart fluent-bit\n" +
      "sudo journalctl -u fluent-bit -n 20 --no-pager",
  };
}

function udpForwarderSteps(ctx: GuideContext, deviceLabel: string): GuideStep[] {
  return [
    {
      title: "Pick a log forwarder machine",
      text:
        `${deviceLabel} sends syslog over the network. Choose any always-on Linux ` +
        "server that the firewall can reach (it can be the SEER server itself). " +
        "Fluent Bit on that server receives the firewall logs and forwards them to " +
        "SEER with this device's key.",
    },
    linuxFluentBitInstall(),
    ...trustSeerStep(ctx, "/etc/fluent-bit/seer-ca.crt"),
    {
      title: "Configure the forwarder",
      text:
        "Replace /etc/fluent-bit/fluent-bit.conf with this. It listens for the " +
        "firewall's syslog on UDP port 5140. Open that port in the forwarder's own " +
        "firewall for the firewall's IP only.",
      code: `[SERVICE]
    Flush         2

[INPUT]
    Name          udp
    Listen        0.0.0.0
    Port          5140
    Format        none
    Tag           seer

${fluentBitOutput(ctx, "/etc/fluent-bit/seer-ca.crt")}`,
    },
    linuxFluentBitStart(),
  ];
}

function portScanTest(ctx: GuideContext): RealTest {
  return {
    title: "Scan the device from outside",
    where:
      "From another computer you own, outside the firewall or on a different network " +
      "segment, with nmap installed:",
    code: `nmap -Pn -p 1-200 ${ctx.deviceHost}`,
    expect:
      "The firewall logs the blocked connections and SEER raises a High alert " +
      "\"Port scan from <your test computer's IP>\" within a minute. SEER needs a " +
      "port-scan detection rule for this; turn it on below.",
    needsPortScanRule: true,
  };
}
//  product guide
export const GUIDES: Record<string, Guide> = {
  seer_agent: {
    summary:
      "SEER's own agent for Linux servers. One install covers logins, account and group changes, " +
      "sudo rules, SSH keys, scheduled jobs and other persistence, listening ports, outbound " +
      "connections, web shells and web server logs. It can also act on the server: blocking an " +
      "address, locking an account or ending a session. No other monitoring tool is needed.",
    questions: [
      {
        id: "cert",
        question: "What kind of certificate does your SEER address use?",
        options: [
          { value: "public", label: "A public one (e.g. Let's Encrypt)" },
          { value: "internal", label: "SEER's own (e.g. Caddy internal, seer.home.arpa)" },
        ],
      },
      {
        id: "response",
        question: "Should SEER be able to act on this server, or only watch it?",
        options: [
          { value: "watch", label: "Watch only: report what it finds" },
          { value: "act", label: "Act as well: block addresses, lock accounts, end sessions" },
        ],
      },
    ],
    steps: (ctx) => {
      const internal = ctx.answers.cert === "internal";
      const ca = internal ? "/tmp/seer-root.crt" : "";
      const responder = ctx.answers.response === "act";

      // Each option is a separate line so the command stays readable when
      // several are set.
      const options = [
        ca ? `SEER_CA_FILE=${ca}` : "",
        `SEER_URL=${ctx.origin}`,
        `SEER_KEY=${ctx.key}`,
        responder ? "SEER_RESPONSE=1" : "",
        responder ? 'SEER_PROTECT="203.0.113.0/24"' : "",
      ].filter(Boolean);

      const steps: GuideStep[] = [
        ...(internal
          ? [
              {
                title: "Give this server SEER's certificate",
                text:
                  "SEER uses its own certificate authority, so the server must be told to trust it. " +
                  "On the machine running SEER, export Caddy's root certificate, then copy it to this " +
                  "server. (Your repository also keeps a copy as caddy-root.crt.)",
                code:
                  "# On the SEER machine:\n" +
                  "docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./seer-root.crt\n\n" +
                  `# Copy it to this server:\nscp seer-root.crt you@${ctx.deviceHost}:${ca}`,
              },
            ]
          : []),
        {
          title: "Install the agent",
          text:
            "Run this on the server as an administrator. It downloads the agent from your SEER, " +
            "checks the download's checksum, creates a locked-down user for it, and starts it as a " +
            "service." +
            (responder
              ? " SEER_RESPONSE installs a second small program that runs as root and is the only " +
                "part able to change the firewall or accounts; the agent itself stays unprivileged " +
                "and only carries messages to it. The helper works out this server's own addresses, " +
                "its gateway, its DNS servers and SEER's address by itself and refuses to block any " +
                "of them, so SEER_PROTECT is for what it cannot know: the range your team works " +
                "from, your VPN, your jump hosts. Give addresses or ranges, not names."
              : " The agent only reads the server and talks to SEER."),
          code:
            `curl -fsSL${ca ? ` --cacert ${ca}` : ""} ${ctx.origin}/api/v1/agent/install.sh | \\\n` +
            `  sudo ${options.join(" \\\n       ")} \\\n       sh`,
        },
        {
          title: "Confirm it is running",
          text:
            "The installer ends by testing the connection. You can repeat the test any time. " +
            "It also lists the log files the agent found; web server logs (Nginx, Apache) are " +
            "picked up automatically if they exist.",
          code:
            "sudo -u seer-agent seer-agent check\n" +
            "sudo systemctl status seer-agent" +
            (responder ? "\nsudo systemctl status seer-responder" : "") +
            "\nsudo journalctl -u seer-agent -n 20",
        },
      ];

      if (responder) {
        steps.push({
          title: "Choose how far SEER may go on this server",
          text:
            "Nothing happens until an organization admin picks a mode for this device, here in " +
            "SEER. It starts at 'off'. 'Practice' runs every safety check and reports what it " +
            "would have done without touching the server, which is the honest way to build " +
            "confidence. 'Live' acts for real, and still only after someone other than the " +
            "requester approves each action, unless your organization's policy allows SEER to " +
            "run that action by itself. Blocks and locks lift themselves after an hour by " +
            "default, and this command undoes everything SEER has done on the server, without " +
            "needing SEER to be reachable.",
          code: "sudo seer-agent responder-reset",
        });
      }

      steps.push(
        {
          title: "Optional: let the agent see which program owns a connection",
          text:
            "By default the agent cannot read other users' processes, so a listening port or " +
            "outbound connection is reported without the program behind it, and the device shows " +
            "'partial' coverage. Reinstalling with SEER_FULL_VISIBILITY=1 grants the agent two " +
            "extra capabilities so it can name the program, and read root's SSH keys, sudo rules " +
            "and scheduled jobs. It is a real increase in what the agent can read, so it is off " +
            "unless you ask for it.",
          code:
            `curl -fsSL${ca ? ` --cacert ${ca}` : ""} ${ctx.origin}/api/v1/agent/install.sh | \\\n` +
            `  sudo ${[...options, "SEER_FULL_VISIBILITY=1"].join(" \\\n       ")} \\\n       sh`,
        },
        {
          title: "If a log file shows as unreadable",
          text:
            "The agent runs as its own limited user. Ubuntu and Debian logs are readable through the " +
            "'adm' group, which the installer adds. On RHEL-based systems /var/log/secure is root-only: " +
            "grant the agent read access to just that file.",
          code: "sudo setfacl -m u:seer-agent:r /var/log/secure",
        }
      );

      return steps;
    },
    realTest: (ctx) => ({
      title: "Real test: password guessing against this server",
      where:
        `From another computer (not this server), try to sign in to ${ctx.deviceHost} over SSH with ` +
        "wrong passwords. Only do this to servers your organization owns.",
      code:
        `for i in $(seq 1 10); do\n` +
        `  ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no \\\n` +
        `      -o StrictHostKeyChecking=no wrong-user@${ctx.deviceHost}\n` +
        `done`,
      expect:
        "Within about a minute: authentication-failure events from your computer's address under " +
        "this device, then one alert 'Repeated failed logins' and one incident (not ten). " +
        "If this server runs a web site, requests such as /?id=1' union select 1-- show as web attacks. " +
        "With response set to live and a matching policy, SEER also blocks the address it saw, and " +
        "your next connection attempt from that computer times out until the block lifts.",
    }),
  },
  linux_server: {
    summary:
      "Collects SSH logins, sudo use and account changes from the server's authentication log.",
    steps: (ctx) => [
      linuxFluentBitInstall(),
      {
        title: "Make sure authentication logs are written",
        text:
          "Ubuntu writes /var/log/auth.log and RHEL-based systems write /var/log/secure. " +
          "Debian 12 and some minimal images only use journald; install rsyslog there.",
        code:
          "ls -l /var/log/auth.log /var/log/secure\n" +
          "# If neither file exists:\n" +
          "sudo apt install -y rsyslog && sudo systemctl enable --now rsyslog",
      },
      ...trustSeerStep(ctx, "/etc/fluent-bit/seer-ca.crt"),
      {
        title: "Configure Fluent Bit",
        text: "Replace /etc/fluent-bit/fluent-bit.conf with this configuration.",
        code: `[SERVICE]
    Flush            2

[INPUT]
    Name             tail
    Path             /var/log/auth.log,/var/log/secure
    Tag              seer
    DB               /var/lib/fluent-bit/auth.db
    Skip_Long_Lines  On

${fluentBitOutput(ctx, "/etc/fluent-bit/seer-ca.crt")}`,
      },
      linuxFluentBitStart(),
    ],
    realTest: (ctx) => ({
      title: "Try to log in over SSH with wrong passwords",
      where:
        "From another computer you own. Each connection allows 3 password attempts; " +
        "run it twice and type a wrong password every time (6 failures).",
      code: `ssh seer-test@${ctx.deviceHost}`,
      expect:
        "Within a minute SEER raises a High alert \"Repeated failed logins from " +
        "<your test computer's IP>\". If you have a block_ip policy, the block request " +
        "for that IP appears in Response Management waiting for approval.",
    }),
  },

  windows_security: {
    summary: "Collects Windows logons, failed logons, account and group changes.",
    steps: (ctx) => windowsSteps(ctx, false),
    realTest: (ctx) => windowsLogonTest(ctx),
  },

  windows_sysmon: {
    summary:
      "Collects Windows security events plus Sysmon process, network and credential-access activity.",
    questions: [
      {
        id: "sysmon",
        question: "Is Sysmon already installed on this computer?",
        options: [
          { value: "missing", label: "No, guide me through installing it" },
          { value: "installed", label: "Yes, it's already installed" },
          { value: "unsure", label: "Not sure" },
        ],
      },
    ],
    steps: (ctx) => windowsSteps(ctx, true),
    realTest: () => ({
      title: "Run a harmless encoded PowerShell command",
      where:
        "On the Windows machine itself. Attackers hide commands this way; this one only " +
        "prints a message.",
      code:
        "powershell -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBFAEUAUgAgAGQAZQB0AGUAYwB0AGkAbwBuACAAdABlAHMAdAAiAA==",
      expect:
        "SEER raises a High alert \"Encoded PowerShell command executed on <computer>\". " +
        "You can also run the failed-logon test from the Windows (Security log) guide.",
    }),
  },

  fortigate: {
    summary: "Collects FortiGate traffic denies and IPS detections.",
    steps: (ctx) => [
      ...udpForwarderSteps(ctx, "FortiGate"),
      {
        title: "Send FortiGate logs to the forwarder",
        text:
          "In the FortiGate CLI, replace FORWARDER_IP with the forwarder's address. Make " +
          "sure your firewall policies log denied traffic and IPS events.",
        code: `config log syslogd setting
    set status enable
    set server "FORWARDER_IP"
    set port 5140
    set mode udp
    set format default
end`,
      },
    ],
    realTest: (ctx) => portScanTest(ctx),
  },

  sophos_firewall: {
    summary: "Collects Sophos Firewall allowed/denied traffic and IPS (IDP) events.",
    steps: (ctx) => [
      ...udpForwarderSteps(ctx, "Sophos Firewall"),
      {
        title: "Send Sophos logs to the forwarder",
        text:
          "In Sophos Firewall go to System services → Log settings → Add (syslog server). " +
          "Enter the forwarder's IP, port 5140, facility DAEMON, format Standard syslog " +
          "protocol. Then tick Firewall rules and IPS for that server and click Apply.",
      },
    ],
    realTest: (ctx) => portScanTest(ctx),
  },

  linux_firewall: {
    summary: "Collects blocked connections from UFW or iptables on a Linux host.",
    steps: (ctx) => [
      linuxFluentBitInstall(),
      {
        title: "Turn on firewall logging",
        text:
          "UFW writes blocked connections to /var/log/ufw.log. For plain iptables, add a " +
          "LOG rule before your DROP rule; those lines go to /var/log/kern.log.",
        code: "sudo ufw logging on",
      },
      ...trustSeerStep(ctx, "/etc/fluent-bit/seer-ca.crt"),
      {
        title: "Configure Fluent Bit",
        text: "Replace /etc/fluent-bit/fluent-bit.conf with this configuration.",
        code: `[SERVICE]
    Flush            2

[INPUT]
    Name             tail
    Path             /var/log/ufw.log,/var/log/kern.log
    Tag              seer
    DB               /var/lib/fluent-bit/firewall.db
    Skip_Long_Lines  On

${fluentBitOutput(ctx, "/etc/fluent-bit/seer-ca.crt")}`,
      },
      linuxFluentBitStart(),
    ],
    realTest: (ctx) => portScanTest(ctx),
  },

  syslog_firewall: {
    summary:
      "For other firewalls that send key=value syslog (field=value pairs such as srcip=, dstip=).",
    steps: (ctx) => [
      ...udpForwarderSteps(ctx, "Your firewall"),
      {
        title: "Send the firewall's logs to the forwarder",
        text:
          "In your firewall's logging settings, add a remote syslog server: the forwarder's " +
          "IP, UDP port 5140, key=value (default/standard) format. SEER reads the common " +
          "field names (srcip/src, dstip/dst, dstport/dpt, action). Contact us if your " +
          "firewall uses CSV or CEF.",
      },
    ],
    realTest: (ctx) => portScanTest(ctx),
  },

  nginx: {
    summary: "Collects Nginx access logs: failed logins, web attacks and vulnerability scanners.",
    steps: (ctx) => webSteps(ctx, "/var/log/nginx/access.log"),
    realTest: (ctx) => webTest(ctx),
  },

  apache: {
    summary: "Collects Apache access logs: failed logins, web attacks and vulnerability scanners.",
    steps: (ctx) =>
      webSteps(ctx, "/var/log/apache2/access.log,/var/log/httpd/access_log"),
    realTest: (ctx) => webTest(ctx),
  },

  microsoft_365: {
    summary:
      "A small collector script pulls Exchange Online message trace every 5 minutes: delivered, failed and quarantined mail.",
    steps: (ctx) => {
      const tenant = /\./.test(ctx.deviceHost) ? ctx.deviceHost : "yourtenant.onmicrosoft.com";

      return [
        {
          title: "Pick the computer that will run the collector",
          text:
            "Any always-on Windows server or VM with internet access (it does not have to be " +
            "a mail server). Open PowerShell as administrator on it and install Microsoft's " +
            "Exchange Online module, version 3.7.0 or later.",
          code:
            "Install-Module ExchangeOnlineManagement -MinimumVersion 3.7.0 -Scope AllUsers -Force\n" +
            "New-Item -ItemType Directory -Force C:\\SEER",
        },
        {
          title: "Create the collector's certificate",
          text:
            "This lets the script sign in to Microsoft 365 without a password. Run it on the " +
            "collector computer. Write down the thumbprint it prints.",
          code:
            '$cert = New-SelfSignedCertificate -Subject "CN=SEER-M365-Collector" `\n' +
            "  -CertStoreLocation Cert:\\LocalMachine\\My -KeySpec Signature -KeyLength 2048 `\n" +
            "  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(2)\n" +
            "Export-Certificate -Cert $cert -FilePath C:\\SEER\\seer-m365.cer\n" +
            "$cert.Thumbprint",
        },
        {
          title: "Register SEER as an app in Microsoft Entra",
          text:
            "In entra.microsoft.com: Applications → App registrations → New registration. " +
            "Name it \"SEER Message Trace\", keep \"Single tenant\", click Register. Copy the " +
            "Application (client) ID. Then open Certificates & secrets → Certificates → " +
            "Upload certificate and choose C:\\SEER\\seer-m365.cer.",
        },
        {
          title: "Give the app read access to message trace",
          text:
            "In the app: API permissions → Add a permission → APIs my organization uses → " +
            "search \"Office 365 Exchange Online\" → Application permissions → tick " +
            "Exchange.ManageAsApp → Add permissions → Grant admin consent. Then in Entra: " +
            "Roles & admins → Global Reader → Add assignments → select \"SEER Message Trace\". " +
            "(Read-only; if message trace later says access denied, use Exchange Administrator.)",
        },
        ...(ctx.tls
          ? [
              {
                title: "Trust SEER's certificate on the collector computer",
                text:
                  "Export SEER's certificate authority on the SEER server, copy seer-ca.crt to " +
                  "the collector computer, and import it into Windows' trusted roots.",
                code:
                  "# On the SEER server:\n" +
                  "docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./seer-ca.crt\n" +
                  "# On the collector computer (administrator PowerShell):\n" +
                  "Import-Certificate -FilePath .\\seer-ca.crt -CertStoreLocation Cert:\\LocalMachine\\Root",
              },
            ]
          : []),
        {
          title: "Save the collector script",
          text:
            "Save as C:\\SEER\\seer-m365.ps1 and fill in the App ID and thumbprint at the top. " +
            "Every run tells SEER it is alive, even when there is no new mail, and prints what " +
            "it sent, so you can see it working.",
          code: `$AppId        = "PASTE-APPLICATION-CLIENT-ID"
$Thumbprint   = "PASTE-CERTIFICATE-THUMBPRINT"
$Organization = "${tenant}"
$Seer         = "${ctx.origin}"
$Headers      = @{ "X-SEER-API-Key" = "${ctx.key}" }
$ErrorActionPreference = "Stop"

# 1. Tell SEER the collector is running (shows as "Reached SEER").
Invoke-RestMethod -Method Post "$Seer/api/v1/ingest/test" -Headers $Headers | Out-Null

# 2. Read the last 15 minutes of mail flow (overlap is fine: SEER drops repeats).
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -AppId $AppId -CertificateThumbprint $Thumbprint \`
  -Organization $Organization -ShowBanner:$false

$end   = (Get-Date).ToUniversalTime()
$start = $end.AddMinutes(-15)
$records = @(Get-MessageTraceV2 -StartDate $start -EndDate $end -ResultSize 5000 |
  Select-Object @{n="Received";e={$_.Received.ToUniversalTime().ToString("o")}},
    SenderAddress, RecipientAddress, Subject, Status, FromIP, ToIP,
    MessageId, @{n="MessageTraceId";e={"$($_.MessageTraceId)"}})
Disconnect-ExchangeOnline -Confirm:$false

# 3. Send them to SEER in batches.
$stored = 0
for ($i = 0; $i -lt $records.Count; $i += 500) {
  $batch  = $records[$i..([Math]::Min($i + 499, $records.Count - 1))]
  $result = Invoke-RestMethod -Method Post "$Seer${ctx.path}" -Headers $Headers \`
    -ContentType "application/json" -Body (ConvertTo-Json @($batch) -Depth 3)
  $stored += $result.stored
}

"$(Get-Date -Format s)  messages read: $($records.Count)  new in SEER: $stored"`,
        },
        {
          title: "Run it once by hand",
          text:
            "It should print a line like \"messages read: 42  new in SEER: 42\". An error here " +
            "is much easier to fix now than inside a scheduled task. \"messages read: 0\" is fine " +
            "if no mail was sent in the last 15 minutes: send yourself an email and run it again.",
          code: "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\SEER\\seer-m365.ps1",
        },
        {
          title: "Run it every 5 minutes",
          text: "Creates a scheduled task that runs the collector as SYSTEM every 5 minutes.",
          code:
            'schtasks /create /tn "SEER Microsoft 365" /sc minute /mo 5 /ru SYSTEM /rl HIGHEST /f ' +
            '/tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\SEER\\seer-m365.ps1"\n' +
            'schtasks /run /tn "SEER Microsoft 365"',
        },
      ];
    },
    realTest: () => ({
      title: "Send a test malware email from outside",
      where:
        "Create a text file named eicar.txt containing only this line, and email it as an " +
        "attachment from a personal account outside your organization to one of your " +
        "mailboxes. EICAR is the industry-standard test file: harmless, but every email " +
        "filter treats it as malware.",
      code: "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
      expect:
        "Microsoft 365 quarantines or rejects it. Within about 10 minutes SEER shows the " +
        "message in this device's received events, and an \"Email from <sender> quarantined\" " +
        "alert if it was quarantined. Message trace reports delivery status only; phishing " +
        "verdicts need the Defender connector (planned).",
    }),
  },

  email_gateway: {
    summary:
      "For email gateways that can export or POST JSON events (sender, recipient, verdict).",
    steps: (ctx) => [
      {
        title: "Send the gateway's events to SEER",
        text:
          "Configure the gateway's webhook or a scheduled export to POST JSON to this " +
          "address with the key header. SEER reads common field names: sender/from, " +
          "recipient/to, sender_ip, subject, verdict/action, spf, dkim, dmarc, message_id.",
        code: `curl -X POST "${ctx.origin}${ctx.path}" \\
  -H "X-SEER-API-Key: ${ctx.key}" -H "Content-Type: application/json" \\
  -d '{"sender":"billing@vendor.example","recipient":"finance@yourco.example",
       "sender_ip":"198.51.100.20","subject":"Invoice","verdict":"phish",
       "action":"delivered","dmarc":"fail","message_id":"<abc@vendor.example>"}'`,
      },
    ],
    realTest: () => ({
      title: "Send a test malware email from outside",
      where:
        "From an external account, email one of your mailboxes a text file (eicar.txt) " +
        "containing only the EICAR test string below: harmless, but detected as malware " +
        "by every filter.",
      code: "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
      expect:
        "When the gateway reports it with a malware or phishing verdict, SEER raises an " +
        "alert \"Blocked malicious email from <sender>\".",
    }),
  },

  wazuh: {
    summary: "Forwards alerts from an existing Wazuh manager into SEER.",
    steps: (ctx) => [
      {
        title: "Install SEER's integration script on the Wazuh manager",
        text:
          "Copy backend/wazuh/custom_seer.py from the SEER project to the manager, then:",
        code:
          "sudo cp custom_seer.py /var/ossec/integrations/custom-seer\n" +
          "sudo chown root:wazuh /var/ossec/integrations/custom-seer\n" +
          "sudo chmod 750 /var/ossec/integrations/custom-seer",
      },
      ...(ctx.tls
        ? [
            {
              title: "Trust SEER's certificate",
              text:
                "The script uses the system certificate store. Export SEER's certificate " +
                "authority on the SEER server and install it on the manager:",
              code:
                "# On the SEER server:\n" +
                "docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./seer-ca.crt\n" +
                "# On the Wazuh manager (Debian/Ubuntu):\n" +
                "sudo cp seer-ca.crt /usr/local/share/ca-certificates/seer-ca.crt\n" +
                "sudo update-ca-certificates",
            },
          ]
        : []),
      {
        title: "Enable the integration",
        text: "Add this inside <ossec_config> in /var/ossec/etc/ossec.conf, then restart.",
        code: `<integration>
  <name>custom-seer</name>
  <hook_url>${ctx.origin}${ctx.path}</hook_url>
  <api_key>${ctx.key}</api_key>
  <alert_format>json</alert_format>
  <level>3</level>
</integration>

# then:
sudo systemctl restart wazuh-manager`,
      },
    ],
    realTest: () => ({
      title: "Trigger a Wazuh brute-force alert",
      where:
        "From another computer, fail SSH logins against any Linux machine running a Wazuh " +
        "agent (run twice, wrong password every time):",
      code: "ssh seer-test@<agent-ip>",
      expect:
        "Wazuh raises its SSH authentication failure alerts, and they appear in SEER's " +
        "Alerts page with source \"wazuh\".",
    }),
  },

  custom_app: {
    summary: "Your own application sends security events to SEER as JSON.",
    steps: (ctx) => [
      {
        title: "Send events from your application",
        text:
          "POST one event or a JSON array (up to 1000) per request. Use event_type " +
          "authentication_failure / authentication_success for logins so SEER's brute-force " +
          "rules apply. Include an id if you may resend the same event.",
        code: `curl -X POST "${ctx.origin}${ctx.path}" \\
  -H "X-SEER-API-Key: ${ctx.key}" -H "Content-Type: application/json" \\
  -d '{"event_type":"authentication_failure","source_ip":"203.0.113.7",
       "username":"admin","hostname":"${ctx.deviceName}",
       "message":"Invalid password","id":"login-12345"}'`,
      },
    ],
    realTest: () => ({
      title: "Fail your application's login 6 times",
      where:
        "From another computer, sign in to your application with a wrong password six " +
        "times, so it sends six authentication_failure events.",
      expect:
        "SEER raises \"Repeated failed logins from <your test computer's IP>\" within a minute.",
    }),
  },
};

// ---------------------------------------------------------
// Shared Windows and web guides
// ---------------------------------------------------------

function windowsSteps(ctx: GuideContext, sysmon: boolean): GuideStep[] {
  // Until they know whether Sysmon exists, show only the check.
  if (sysmon && ctx.answers.sysmon === "unsure") {
    return sysmonSteps("unsure");
  }

  const channels = sysmon
    ? "Security,Microsoft-Windows-Sysmon/Operational"
    : "Security";

  const steps: GuideStep[] = [
    {
      title: "Install Fluent Bit for Windows",
      text:
        "Download the Windows installer from fluentbit.io (Download → Windows) and install " +
        "it to C:\\Program Files\\fluent-bit. Then create its data folder:",
      code: "New-Item -ItemType Directory -Force C:\\ProgramData\\fluent-bit",
    },
    {
      title: "Record failed logons",
      text:
        "Make sure Windows audits failed logons (on by default on servers, sometimes off " +
        "on workstations). Run in an administrator PowerShell window:",
      code: 'auditpol /set /subcategory:"Logon" /success:enable /failure:enable',
    },
  ];

  if (sysmon) {
    steps.push(...sysmonSteps(ctx.answers.sysmon));
  }

  steps.push(...trustSeerStep(ctx, "C:\\Program Files\\fluent-bit\\conf\\seer-ca.crt", true));

  steps.push(
    {
      title: "Configure Fluent Bit",
      text:
        "Replace C:\\Program Files\\fluent-bit\\conf\\fluent-bit.conf with this configuration.",
      code: `[SERVICE]
    Flush         2

[INPUT]
    Name          winevtlog
    Channels      ${channels}
    Interval_Sec  1
    DB            C:\\ProgramData\\fluent-bit\\winevtlog.sqlite
    Tag           seer

${fluentBitOutput(ctx, "C:\\Program Files\\fluent-bit\\conf\\seer-ca.crt")}`,
    },
    {
      title: "Run Fluent Bit as a Windows service",
      text:
        "In an administrator PowerShell window. The service runs as LocalSystem, which can " +
        "read the Security log.",
      code: `New-Service -Name fluent-bit -StartupType Automatic -DisplayName "Fluent Bit (SEER)" \`
  -BinaryPathName '"C:\\Program Files\\fluent-bit\\bin\\fluent-bit.exe" -c "C:\\Program Files\\fluent-bit\\conf\\fluent-bit.conf"'
Start-Service fluent-bit
Get-Service fluent-bit`,
    },
    {
      // Logs tell SEER what is happening on the machine. This tells it
      // what the machine is running, which is what lets SEER assess its
      // vulnerabilities rather than only its events.
      title: "Send SEER the machine's software inventory (recommended)",
      text:
        "This lets SEER tell you whether this machine is missing Windows updates, running " +
        "a version of Windows that no longer gets security fixes, or carrying outdated " +
        "software with known vulnerabilities. It only reads — it changes nothing. Run it " +
        "in the same administrator PowerShell window, then add this machine under " +
        "Vulnerabilities to see what it finds.",
      code: `Invoke-WebRequest -Uri "${ctx.origin}/api/v1/agent/windows-inventory.ps1" \`
  -OutFile "$env:ProgramData\SEER\windows-inventory.ps1"
& "$env:ProgramData\SEER\windows-inventory.ps1" \`
  -ServerUrl "${ctx.origin}" -ApiKey "${ctx.key}" -Install`,
    }
  );

  return steps;
}

function windowsLogonTest(ctx: GuideContext): RealTest {
  return {
    title: "Fail network logons with a wrong password",
    where:
      "From another Windows computer on the network, run this 6 times (it tries to " +
      "connect to the machine's admin share with a wrong password). Failing an RDP " +
      "login 6 times works too.",
    code: `net use \\\\${ctx.deviceHost}\\IPC$ /user:administrator WrongPassword123`,
    expect:
      "Within a minute SEER raises a High alert \"Repeated failed logins from <your " +
      "test computer's IP>\" based on Windows event 4625.",
  };
}

function webSteps(ctx: GuideContext, logPath: string): GuideStep[] {
  return [
    linuxFluentBitInstall(),
    ...trustSeerStep(ctx, "/etc/fluent-bit/seer-ca.crt"),
    {
      title: "Configure Fluent Bit",
      text:
        "Replace /etc/fluent-bit/fluent-bit.conf with this. SEER reads the standard " +
        "\"combined\" access-log format that Nginx and Apache use by default.",
      code: `[SERVICE]
    Flush            2

[INPUT]
    Name             tail
    Path             ${logPath}
    Tag              seer
    DB               /var/lib/fluent-bit/web.db
    Skip_Long_Lines  On

${fluentBitOutput(ctx, "/etc/fluent-bit/seer-ca.crt")}`,
    },
    linuxFluentBitStart(),
  ];
}

function webTest(ctx: GuideContext): RealTest {
  return {
    title: "Send a harmless SQL-injection probe to your site",
    where:
      "From another computer. The request is written to the access log even if the " +
      "page does not exist; it does not attack anything.",
    code: `curl "http://${ctx.deviceHost}/?id=1%20UNION%20SELECT%20NULL--"`,
    expect:
      "SEER raises a High alert \"SQL injection attempt from <your test computer's IP>\". " +
      "Failing your site's login 6 times (HTTP 401/403 on a login URL) raises a " +
      "brute-force alert too.",
  };
}

// ---------------------------------------------------------
// Sysmon: install it, or use the one already there
// ---------------------------------------------------------

const SYSMON_CONFIG_URL =
  "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml";

function sysmonSteps(answer: string | undefined): GuideStep[] {
  if (answer === "installed") {
    return [
      {
        title: "Check that Sysmon is running and recording",
        text:
          "The service is called Sysmon64 (or Sysmon on 32-bit Windows). It should show " +
          "Running, and the second command should list recent Sysmon events. If it lists " +
          "nothing, Sysmon is installed but not recording: follow the optional step below.",
        code:
          "Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue\n" +
          'Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3',
      },
      {
        title: "Optional: use SEER's recommended Sysmon configuration",
        text:
          "Skip this if your team already maintains a Sysmon configuration. Otherwise this " +
          "switches Sysmon to the widely used SwiftOnSecurity configuration, which records " +
          "the process, network and credential-access activity SEER detects attacks from. " +
          "It replaces the current configuration; Sysmon keeps running.",
        code:
          "New-Item -ItemType Directory -Force C:\\Sysmon; cd C:\\Sysmon\n" +
          `Invoke-WebRequest ${SYSMON_CONFIG_URL} -OutFile sysmonconfig-export.xml\n` +
          "Sysmon64.exe -c .\\sysmonconfig-export.xml",
      },
    ];
  }

  if (answer === "unsure") {
    return [
      {
        title: "Check whether Sysmon is installed",
        text:
          "Run this in PowerShell. If it lists a service named Sysmon64 or Sysmon, choose " +
          "\"Yes, it's already installed\" above. If it lists nothing, choose \"No, guide me " +
          "through installing it\". The rest of the steps appear once you choose.",
        code: "Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue",
      },
    ];
  }

  // Not installed (the default): guide the whole installation.
  return [
    {
      title: "Download Sysmon from Microsoft",
      text:
        "Sysmon is a free Microsoft Sysinternals tool that records detailed process, network " +
        "and credential-access activity. Run these in an administrator PowerShell window. " +
        "If downloads are blocked, open the two links in a browser and save the files into " +
        "C:\\Sysmon instead (extract the zip there).",
      code:
        "New-Item -ItemType Directory -Force C:\\Sysmon\n" +
        "cd C:\\Sysmon\n" +
        "Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip\n" +
        "Expand-Archive Sysmon.zip -DestinationPath . -Force",
    },
    {
      title: "Download the recommended configuration",
      text:
        "This tells Sysmon what to record. SwiftOnSecurity's configuration is the most widely " +
        "used starting point: high value events, low noise.",
      code:
        `Invoke-WebRequest ${SYSMON_CONFIG_URL} -OutFile sysmonconfig-export.xml\n` +
        "Get-ChildItem Sysmon64.exe, sysmonconfig-export.xml",
    },
    {
      title: "Install Sysmon",
      text:
        "Still in C:\\Sysmon. The .\\ in front is required: PowerShell only runs programs from " +
        "the current folder when you include it. It should finish with \"Sysmon64 started\".",
      code: ".\\Sysmon64.exe -accepteula -i .\\sysmonconfig-export.xml",
    },
    {
      title: "Confirm Sysmon is recording",
      text: "The service should show Running, and the second command should list recent events.",
      code:
        "Get-Service Sysmon64\n" +
        'Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3',
    },
  ];
}

// ---------------------------------------------------------
// Connection test: run on the device to prove it reaches SEER
// ---------------------------------------------------------

const WINDOWS_PRODUCTS = new Set(["windows_security", "windows_sysmon", "microsoft_365"]);

export function connectionTestFor(product: string, ctx: GuideContext): ConnectionTest {
  if (product === "seer_agent") {
    return {
      where: "On the server where the agent is installed.",
      code: "sudo -u seer-agent seer-agent check",
    };
  }

  const url = `${ctx.origin}/api/v1/ingest/test`;

  if (WINDOWS_PRODUCTS.has(product)) {
    return {
      where:
        product === "microsoft_365"
          ? "On the collector computer, in PowerShell. (The collector script also does this on every run.)"
          : "On this Windows computer, in PowerShell.",
      code: `Invoke-RestMethod -Method Post "${url}" -Headers @{ "X-SEER-API-Key" = "${ctx.key}" }`,
    };
  }

  const where: Record<string, string> = {
    fortigate: "On the log forwarder server (the firewall itself cannot run commands).",
    sophos_firewall: "On the log forwarder server (the firewall itself cannot run commands).",
    syslog_firewall: "On the log forwarder server (the firewall itself cannot run commands).",
    wazuh: "On the Wazuh manager.",
    email_gateway: "On the machine that will send the gateway's events.",
    custom_app: "On the server your application runs on.",
  };

  const ca = ctx.tls && product !== "wazuh" ? " --cacert /etc/fluent-bit/seer-ca.crt" : "";

  return {
    where: where[product] ?? "On this device, in a terminal.",
    code: `curl -sS -X POST "${url}" -H "X-SEER-API-Key: ${ctx.key}"${ca}`,
  };
}
