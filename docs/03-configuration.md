# 3. Configuration

SEER is configured with environment variables. Set them in the `.env` file in
the project root; `compose.yaml` passes the ones it lists to the API. To pass
a variable that `compose.yaml` does not list yet, add it under
`services.api.environment`.

## Required

| Variable | Meaning |
|----------|---------|
| `SEER_BIND_IP` | address the HTTPS port is published on |

## Secrets (generated, not set)

SEER generates these on first start and stores them in the `seer_secrets`
volume. Set one in `.env` only to bring it over from an older install or to
rotate it; a value set there is used instead of the stored one.

| Variable | Meaning |
|----------|---------|
| `POSTGRES_PASSWORD` | the database password (used when the database is first created) |
| `SECRET_KEY` | signs sign-in tokens; changing it signs everyone out |
| `INTEGRATION_ENCRYPTION_KEY` | Fernet key that encrypts stored credentials; changing it makes them unreadable |
| `POSTGRES_DB`, `POSTGRES_USER` | database and user names, both `seer` by default |

## Network and certificates

| Variable | Meaning |
|----------|---------|
| `SEER_SITE_ADDRESS` | comma-separated names/IPs SEER answers on (default `seer.home.arpa`) |
| `SEER_ACME_EMAIL` | set with a public name to get a Let's Encrypt certificate |
| `SEER_PUBLIC_URL` | the address people open from an email, e.g. `https://seer.example.com`; invitation, reset and alert links are built from it |

## Accounts

| Variable | Meaning |
|----------|---------|
| `SEER_ALLOW_SIGNUP` | let new organizations create accounts from the landing page after the first one (default `false`: the first account is always allowed, everyone else joins by invitation) |
| `SEER_SIGNUP_HOURLY_LIMIT` | most new organizations allowed per hour when sign-up is open (default `20`) |

## Response safety

| Variable | Meaning |
|----------|---------|
| `SEER_PROTECTED_NETWORKS` | comma-separated IPs/CIDRs SEER must never block: gateways, DNS, jump hosts, your office |
| `SEER_ALLOW_LOOPBACK_INTEGRATIONS` | allow integrations that point at the local machine (default `false`) |
| `SEER_COMMAND_SIGNING_KEY` | key that signs commands sent to agents |

## AI assistant

| Variable | Meaning |
|----------|---------|
| `AI_ENABLED` | `true`/`false` |
| `OLLAMA_BASE_URL`, `OLLAMA_MODEL` | local model endpoint and name |
| `AI_REQUEST_TIMEOUT` | seconds (compose sets 120) |
| `AI_MINIMUM_SEVERITY` | lowest alert severity the AI analyses |

## Notifications

| Variable | Meaning |
|----------|---------|
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TIMEOUT` | email |
| `SMS_PROVIDER`, `SMS_BASE_URL`, `SMS_API_KEY`, `SMS_USERNAME`, `SMS_SENDER`, `SMS_TIMEOUT` | text messages |
| `NOTIFY_MINIMUM_SEVERITY` | lowest severity that notifies |
| `NOTIFY_MAX_PER_HOUR` | cap, so a storm cannot flood phones |

## Vulnerability assessment

| Variable | Default | Meaning |
|----------|---------|---------|
| `NVD_API_KEY` | none | free NIST key; enables live CVE lookups |
| `SEER_TEMPLATE_AUTO_UPDATE` | `true` | refresh vulnerability templates daily |
| `SEER_TEMPLATE_REFRESH_HOURS` | `24` | how often |
| `SEER_TEMPLATES_URL` | community repository | where templates are downloaded from |
| `SEER_TEMPLATES_DIR` | `data/templates` | where they are stored |
| `SEER_TEMPLATE_THOROUGH` | off | run every applicable template rather than fingerprint-matched ones |
| `SEER_NMAP_ENABLED` | `true` | use Nmap when installed |
| `SEER_NMAP_PATH` | search `PATH` | explicit path to `nmap` |
| `SEER_ZAP_URL`, `SEER_ZAP_API_KEY` | none | connect an OWASP ZAP daemon |
| `SEER_CODE_DIR` | internal | where uploaded code is unpacked |
| `SEER_ACTIVE_MAX_REQUESTS` | `400` | request budget for one active test |
| `SEER_ACTIVE_MAX_SECONDS` | `180` | time budget |
| `SEER_ACTIVE_MAX_PARAMS` | `120` | most parameters tested |
| `SEER_ACTIVE_TIME_DELAY` | `5` | seconds used for timing-based confirmation |

## Agent files

`SEER_AGENT_DIR` and `SEER_AGENT_DIST` say where the agent source and the
compiled agent binaries live; the Docker image sets them.

## Scheduled jobs

The API runs these in the background: scheduled detection, agent command
expiry, playbook checks, vulnerability prioritisation, data retention, and the
daily template refresh. `SEER_API_WORKERS` should stay at `1` unless you have
moved the scheduler out of the API process, otherwise each worker would run
every job.
