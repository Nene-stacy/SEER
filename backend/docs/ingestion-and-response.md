# SEER ingestion and automated response

This explains how to send logs from any source into SEER and how to
let SEER respond. Wazuh is one optional source; companies with no
monitoring tool can ship logs straight to SEER.

```
 Linux / Windows / web / firewall / email / SEER agent / Wazuh
                         │
          POST /api/v1/ingest/{source_type}
                         │
   adapter ─► normalized Event (raw payload kept) ─► replay check
                         │
         ┌───────────────┴────────────────┐
   signals (IPS hit, phishing,       detection rules (brute force,
   mimikatz, ARP spoofing...)        failed→success, port scan)
         └───────────────┬────────────────┘
          one open alert per rule + attacker
                         │
        response policies ─► Response Management ─► providers
        (create_incident groups one attack into one incident;
         block_ip / notify go to Wazuh, webhooks, ...)
```

## 1. Connect a device

The easiest way is the dashboard: **Data Sources → Add device or tool**.
It asks what you are connecting (Linux server, Windows with Sysmon,
FortiGate, Nginx, Microsoft 365, Wazuh, ...), creates a key for that one
device, shows step-by-step instructions with the key and SEER address
filled in, confirms when the first logs arrive, and gives a real attack
test to prove detection works. Each device's key only works for its own
log type, can be rotated, and can be revoked without affecting others.

The same is available through the API:

```http
POST /api/v1/data-sources/
{"product": "linux_server", "name": "web-01", "hostname": "10.0.0.21"}
```

`GET /api/v1/data-sources/products` lists the products. A generic,
not-device-specific key can still be created as an org admin:

```http
POST /api/v1/integrations/credentials
{"name": "Log shippers", "provider": "seer"}
```

The response contains `api_key` **once**. Send it as
`X-SEER-API-Key`. The organization always comes from the key, never
from the payload.

## 2. Source types

`GET /api/v1/ingest/sources` lists them.

| source_type    | Input | What it understands |
|----------------|-------|---------------------|
| `linux_syslog` | text  | auth.log / secure / syslog: sshd, PAM, sudo, useradd/usermod (RFC 3164 / 5424) |
| `windows`      | JSON  | Security log (4624, 4625, 4720, 4728/4732/4756, 4740, 1102, 7045 …) and Sysmon (1, 3, 10, 22 …) from Fluent Bit (EventData map or StringInserts), Winlogbeat or flat exports |
| `firewall`     | text  | key=value logs: FortiGate, Sophos, iptables/UFW kernel logs, generic; IPS hits become alerts |
| `web_access`   | text  | Nginx/Apache combined or common log, or JSON access records; login failures, SQLi, traversal, XSS, command injection, Log4Shell, scanners |
| `email`        | JSON  | Mail gateway, Microsoft 365 message trace / Defender, Google Workspace: phishing/malware verdicts, DMARC failures |
| `generic`      | JSON  | SEER common schema; used by custom apps and the SEER agent. `arp_spoofing`, `dhcp_spoofing`, `dns_spoofing`, `tls_interception`, `malware_detected`, `ransomware_behavior` are alerts by themselves |

Bodies can be a JSON array, `{"events": [...]}`, a single JSON object,
or for text sources `text/plain` with one line per log line. Shipper
envelopes such as Fluent Bit's `{"date": …, "log": "<line>"}` are
unwrapped automatically.

Limits: 2 MB per request, 1000 records per request, 64 KB per record,
300 requests per minute per key. The same record delivered twice is
stored once.

### Quick test

```bash
curl -k https://seer.local/api/v1/ingest/linux_syslog \
  -H "X-SEER-API-Key: $SEER_KEY" -H "Content-Type: text/plain" \
  --data-binary @/var/log/auth.log
```

### Linux servers (Fluent Bit)

```ini
[INPUT]
    Name   tail
    Path   /var/log/auth.log,/var/log/secure
    Tag    auth

[INPUT]
    Name   tail
    Path   /var/log/nginx/access.log
    Tag    web

[OUTPUT]
    Name        http
    Match       auth
    Host        seer.local
    Port        443
    URI         /api/v1/ingest/linux_syslog
    Format      json
    Header      X-SEER-API-Key ${SEER_KEY}
    tls         On

[OUTPUT]
    Name        http
    Match       web
    Host        seer.local
    Port        443
    URI         /api/v1/ingest/web_access
    Format      json
    Header      X-SEER-API-Key ${SEER_KEY}
    tls         On
```

### Firewalls and network devices

Point the device's syslog at a small rsyslog or Fluent Bit `syslog`
input, and forward to `/api/v1/ingest/firewall` as above. Key=value
formats (FortiGate, Sophos, iptables/UFW) work without configuration.

### Windows (Fluent Bit)

Use Fluent Bit on Windows too. (NXLog Community Edition cannot add the
`X-SEER-API-Key` header, so it cannot authenticate to SEER.) SEER reads
both named `EventData` maps and Fluent Bit's default `StringInserts`
list for the security-relevant events.

```ini
[INPUT]
    Name          winevtlog
    Channels      Security,Microsoft-Windows-Sysmon/Operational
    Interval_Sec  1
    DB            C:\ProgramData\fluent-bit\winevtlog.sqlite
    Tag           seer

[OUTPUT]
    Name          http
    Match         seer
    Host          seer.local
    Port          443
    URI           /api/v1/ingest/windows
    Format        json
    Header        X-SEER-API-Key ${SEER_KEY}
    tls           On
```

### Email

Export message trace / gateway events as JSON and POST them to
`/api/v1/ingest/email`, for example from a scheduled script or a
gateway webhook.

## 3. Detection

Every organization gets the default repeated failed login rule unless
it saves its own `repeated_failed_logins` rule. Add more with `POST /api/v1/detection-rules/`, using
`rule_type` `repeated_failed_logins`, `failed_logins_followed_by_success`
or `port_scan`. Rules run right after each ingestion request and
every minute.

Duplicate alerts are suppressed: while an alert for the same rule and
attacker is open or acknowledged, new activity updates that alert
instead of creating another one.

## 4. Automated response

### Connect a provider

```http
POST /api/v1/integrations/configs/
{"provider": "wazuh", "name": "HQ manager",
 "base_url": "https://10.0.0.20:55000",
 "username": "seer-ar", "secret": "…", "verify_tls": true}

POST /api/v1/integrations/configs/{id}/test
```

Create a dedicated Wazuh API user that can only run active responses.
`provider: "webhook"` sends `notify` messages to Slack, Mattermost or
any HTTPS endpoint.

### Create policies

```http
POST /api/v1/response-policies/
{"action_name": "create_incident", "enabled": true,
 "auto_execute": true, "minimum_severity": 3}

POST /api/v1/response-policies/
{"action_name": "notify", "enabled": true,
 "auto_execute": true, "minimum_severity": 4}

POST /api/v1/response-policies/
{"action_name": "block_ip", "rule_name": "repeated_failed_logins",
 "enabled": true, "minimum_severity": 3,
 "parameters": {"agent_ids": ["001", "002"]}}
```

* `rule_name` `"*"` matches every rule. An exact rule policy wins over
  the wildcard for the same action.
* `create_incident` adds the alert to the open SEER incident for the
  same attacker (or user/host when there is no IP) from the last 24
  hours, so one attack is one incident.
* Destructive actions (`block_ip`, …) always wait for a human. SEER
  resolves the exact IP, agents and integration when it raises the
  request, so approving is one step, and approval executes
  immediately:

```http
POST /api/v1/responses/{id}/decision
{"decision": "APPROVED", "comments": "confirmed brute force"}
```

The requester cannot approve their own request. Repeat block requests
for the same IP within 24 hours are recorded as `CANCELLED`
duplicates.

### Safety settings

| Variable | Purpose |
|----------|---------|
| `SEER_PROTECTED_NETWORKS` | Comma-separated IPs/CIDRs SEER must never block: gateways, DNS, jump hosts, SOC workstations |
| `SEER_ALLOW_LOOPBACK_INTEGRATIONS` | `true` only in labs where Wazuh runs on the SEER host |
| `INTEGRATION_ENCRYPTION_KEY` | Fernet key for integration secrets (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`) |

SEER also refuses to block loopback, link-local, multicast and
reserved addresses, the Wazuh manager itself and the reporting agent.
Outbound integrations cannot target loopback, link-local or cloud
metadata addresses; this is checked when saved and again on each call.

## 5. Playbooks

A policy lets SEER take one action. A playbook answers one kind of alert
with several actions in order, and then checks whether the attack
actually stopped.

```http
POST /api/v1/playbooks
{"name": "Contain brute force",
 "rule_name": "repeated_failed_logins",
 "minimum_severity": 4,
 "verify_minutes": 10,
 "steps": [
   {"action": "agent_block_ip", "auto_execute": true},
   {"action": "agent_end_session"},
   {"action": "create_incident", "continue_on_failure": true}
 ]}
```

New playbooks are created disabled. Enable one with
`PUT /api/v1/playbooks/{id}` and `{"enabled": true}`.

### How a run behaves

* Steps run one at a time. A step that needs approval holds the run at
  `WAITING_APPROVAL` until someone decides, so a playbook is never a way
  around the two-person rule.
* `auto_execute` on a step skips approval, and is refused for any action
  SEER cannot undo. Only reversible agent actions qualify.
* `continue_on_failure` carries the run past a step that did not work.
  Without it, a failed step ends the run at `FAILED`.
* A rejected step ends the run at `CANCELLED`. A run whose approval never
  comes is abandoned after 24 hours.
* When a playbook matches an alert, the single-action policies are
  skipped for that alert. Otherwise the same address would be blocked
  twice and two approvals requested.
* An exact `rule_name` wins over `"*"`, as with policies.
* One run per playbook per alert, so a re-detected alert does not repeat
  the actions.

### Did the attack stop?

This is the part a policy cannot do. After the last step, SEER records
the time and waits `verify_minutes`. It then counts events from the same
subject — the attacker's address, or the host or account when there is no
address — that arrived *after* the steps finished.

* No further activity: the run ends `STOPPED`.
* Activity continued: the run ends `CONTINUED`, and SEER raises a
  severity 5 alert, `playbook_response_ineffective`, linked to the
  original. Automated response has done what it can and says so instead
  of reporting success.

Set `verify_minutes` to `0` to skip the check. The run then ends
`STOPPED` with an outcome saying the result is unknown.

```http
GET /api/v1/playbooks/runs?status=CONTINUED
GET /api/v1/playbooks/actions     # which actions a step may use
```

## 6. Telling people

SEER is for organizations with nobody watching a dashboard. A finding
that reaches no one did nothing, and a containment waiting for approval
that nobody knows about is worse than none: SEER has decided what to do
and then sat on it.

Add recipients in Settings, or through the API:

```http
POST /api/v1/notifications/recipients
{"name": "Ada (IT contractor)", "email": "ada@example.com",
 "phone": "+2348012345678", "minimum_severity": 3,
 "on_alert": true, "on_approval": true}

POST /api/v1/notifications/recipients/{id}/test
```

Recipients are not SEER users. The person who needs reaching is often an
IT contractor or a manager who never signs in.

### What gets sent

* **A finding**, once, at Medium severity and above, carrying what SEER
  found and what the local AI model makes of it.
* **A request to approve a containment**, when SEER wants to act and the
  action needs a person. This one is time-critical: until somebody
  answers, nothing happens.

Both carry a link to SEER when `SEER_PUBLIC_URL` is set.

### What stops it becoming noise

* Nothing below Medium is sent. Low findings are constant on any server
  with an internet-facing port.
* Each recipient can raise their own threshold to High and above.
* One message per finding per person, however many times the alert is
  re-detected as an attack continues.
* A cap per recipient per hour (`NOTIFY_MAX_PER_HOUR`, default 12). Over
  that, messages are recorded as `SUPPRESSED` and the findings stay in
  the dashboard.

`GET /api/v1/notifications/deliveries` is the record of what was sent,
including failures and the gateway's own reason, so "was anyone told?"
has an answer after an incident.

### Channels

| Setting | Purpose |
|---------|---------|
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | Email. Port 587 upgrades with STARTTLS; set `SMTP_USE_SSL=true` for 465 |
| `SMS_PROVIDER` | `termii`, `africastalking`, `generic`, or `none` |
| `SMS_API_KEY`, `SMS_SENDER`, `SMS_USERNAME`, `SMS_BASE_URL` | Gateway credentials. `generic` posts `{"to","message","from"}` to `SMS_BASE_URL` with the key as a bearer token |

`GET /api/v1/notifications/status` reports which channels this server can
actually use, so the dashboard says "email is not set up here" rather
than accepting an address that will never receive anything.

Sending never interrupts SEER. A mail server being down is recorded
against the delivery and detection carries on.

### The AI's part

**Every** alert is read once by the local Ollama model (`OLLAMA_MODEL`,
default `qwen2.5:7b-instruct`) and the reading is stored on the alert, so the
dashboard, the email and the text message all say the same thing. It
gives a summary, an assessment with a confidence, and suggested steps.

No alert reaches a person without it: a team with no analyst cannot tell
a harmless Low alert from a worrying one, so the explanation belongs on
all of them. The severity floor applies to who gets *contacted*, not to
what gets read.

The question changes with the severity, because what a reader needs from
a Low alert is the opposite of what they need from a Critical one:

| Severity | What SEER is asked for |
|----------|------------------------|
| Info, Low | Whether it can be ignored, and why. Most alerts here are routine, and a list of steps nobody should take wastes the time of the one person who has none |
| Medium | What it probably is, then what to check and in what order, within a few minutes |
| High | What appears to be happening, what to do now in order, and what to preserve as evidence first |
| Critical | The single most urgent action first, then evidence to keep, then how to confirm the activity stopped |

The model is also told the reader runs the organization's IT but is not a
security specialist, to avoid jargon, and that "this can be ignored,
because X" is more useful than steps not worth taking.

`AI_MINIMUM_SEVERITY` raises the floor if the model cannot keep up on a
busy server. `POST /api/v1/alerts/{id}/explain` takes a fresh reading on
demand, which is how an alert raised while Ollama was down gets one.

It is advice for a person, never an authorization. Approval rules do not
consult it, and no action runs because the model suggested it.

## 7. Running SEER for other people

### Giving someone access

An admin invites by email; the person chooses their own password from a
link. Nobody else ever knows it.

```http
POST /api/v1/users/invite
{"email": "ada@example.com", "role": "ANALYST"}
```

The link works once and expires in seven days. If SEER has no mail server
configured the response carries the link instead, so an invitation is
never lost — without that, a SEER with no SMTP could create accounts
nobody could activate.

Someone who forgets their password uses "Forgot your password?" on the
sign-in page. That answers identically whether or not the address has an
account, so the form cannot be used to discover who uses SEER. Reset
links last an hour, and each account is limited to five requests an hour.

Only a SHA-256 hash of each link is stored, so a copy of the database
does not let anyone take over an account. Issuing a new link cancels any
earlier unused one.

### Sessions

Access tokens carry the account's `token_version`. Raising it invalidates
every token issued before, which happens when:

* someone sets or resets their password, so a reset after a break-in
  removes the intruder rather than only changing what the owner types;
* an admin deactivates an account, which previously left an open session
  working for up to an hour.

### Where the AI model runs

`OLLAMA_BASE_URL` decides. Pointing it at `host.docker.internal` only
works on Docker Desktop; on a Linux server that name does not resolve.

```bash
# SEER runs the model itself, nothing to install on the host.
# The ollama-pull service downloads the model automatically on first
# start, so this one command is all that is needed:
#   .env: OLLAMA_BASE_URL=http://ollama:11434
docker compose --profile ai up -d
# (optional) swap the model later without editing .env:
docker compose exec ollama ollama pull qwen2.5:7b-instruct
```

Ollama is not published on any port: it has no authentication, so only
SEER should reach it. Point `OLLAMA_BASE_URL` at a GPU machine instead if
you have one.

### Still needed before many people rely on it

* **A real certificate.** Caddy issues its own, so every browser warns
  and every agent needs the root certificate by hand. Fine for one
  person, not for a team.
* **Two-factor authentication.** For a tool that can block addresses and
  lock accounts across a company's servers, one password is thin.
* **Shared rate limiting.** The sign-in protection counts per process, so
  it weakens with more than one API worker.

## Not built yet

* Reporting of any kind: no exports, no scheduled reports. GRC and
  vulnerability assessment both need this first, because a control
  nobody can produce evidence for is a checkbox, not compliance.
* Providers for `isolate_host`, firewall APIs (FortiGate, pfSense, Palo
  Alto) and EDRs.
* A Windows agent. Windows is monitored through Fluent Bit reading the
  Security log, which cannot act on the machine.
* Vulnerability assessment. The agent already reports installed
  packages; matching them against CVEs is not written yet.
* Two-factor authentication, and rate limiting shared across API
  workers.
* Approving a containment from the message itself. It needs a signed
  single-use link, and it must still refuse to let a requester approve
  their own action.
* Moving the Wazuh endpoint onto the shared pipeline.
