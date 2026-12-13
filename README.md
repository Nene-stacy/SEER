<div align="center">

# SEER

### An open-source virtual Security Operations Centre for organizations with no security team.

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Self-hosted](https://img.shields.io/badge/deploy-self--hosted-success.svg)](#quick-start)
[![Docker](https://img.shields.io/badge/runs%20on-Docker%20Compose-2496ED.svg)](#quick-start)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

**SEER watches your systems for attacks, responds safely, and hunts for vulnerabilities across your networks, servers, web apps, APIs and source code then tells you, in plain language, what it found and how to fix it.**

Self-hosted, so your logs and scan results never leave your infrastructure. No Nessus, Qualys or paid scanner required.

</div>

---

## Table of contents

- [Demo](#demo)
- [Why SEER](#why-seer)
- [What it does](#what-it-does)
  - [Monitoring (SIEM)](#monitoring-siem)
  - [Response (SOAR)](#response-soar)
  - [Vulnerability assessment](#vulnerability-assessment)
- [Requirements](#requirements)
- [Quick start](#quick-start)
  - [Email (optional)](#email-optional)
  - [AI features (optional)](#ai-features-optional)
- [Architecture](#architecture)
- [Documentation](#documentation)
- [Safety by design](#safety-by-design)
- [Credentialed scanning](#credentialed-scanning)
- [Honest limits](#honest-limits)
- [Roadmap](#roadmap)
- [Development](#development)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)


## Why SEER

Most security tools assume you already have a security team to run them. SEER is built for the organizations that don't the ones shipping products to market who need to know their systems are watched and their software is checked *before* something goes wrong. It does the work a junior SOC and a vulnerability scanner would, autonomously, and hands you a named, prioritised list a developer or a pen tester can act on.

> Built so that an organization without a security team can handle security as though it had one.

## What it does

| | |
|---|---|
| **Watch — SIEM** | Collects logs from Linux and Windows hosts, firewalls, web servers, email platforms and the SEER agent. Detects brute force, suspicious logins, port scans, phishing, malware behaviour and network attacks, and groups related alerts into a single incident. |
| **Respond — SOAR** | Investigates, enriches, notifies and with approval contains: block an IP, lock an account, end a session. Actions are limited, reversible, approved where destructive, and fully audited. |
| **Find weaknesses** | Scans networks, servers, web apps, APIs and source code on its own, ranks findings by what matters to *your* organization, and explains each fix. |

### Monitoring (SIEM)

SEER normalises Windows Security and **Sysmon** events, Linux auth logs, firewall/IPS lines, web-server logs and email-platform events, then raises alerts on both single events and patterns over time:

- **Account & access** — brute force, failed-then-success logins, Kerberos failures, privileged-group changes, account lockouts, audit-log clearing.
- **Windows threat activity** — malicious PowerShell (download cradles, encoded/hidden runs, AMSI bypass, in-memory loaders), credential theft (Mimikatz, LSASS dumps, SAM/NTDS extraction), living-off-the-land tools (certutil/bitsadmin downloaders, mshta, regsvr32 squiblydoo, rundll32 abuse, WMIC exec, PsExec), **Office/PDF apps spawning a shell**, dropped executables (temp, Downloads, **Startup folder**, disguised double extensions), and registry **persistence** (Run keys, Winlogon, AppInit DLLs, IFEO, services).
- **Network** — port scans and connection patterns.
- **Detection content is MITRE ATT&CK-tagged** and tuned to avoid alerting on ordinary administration. Teams can add their own rules through the detection-rules API.

### Response (SOAR)

Investigate and enrich an alert, notify by webhook, and contain with approval — block an IP, lock an account, end a session. Agent commands are **signed, single-use and expire in ten minutes**; blocks and locks expire on their own; destructive actions require sign-off; everything is audited.

### Vulnerability assessment

SEER finds problems six ways:

1. **Network & service scan** — open ports, product/version identification (Nmap is built in and driven by SEER), known-vulnerable releases, services that allow unauthenticated access.
2. **Web scan** — TLS, exposed files and admin consoles (`.git`, `.env`, phpMyAdmin, Spring Actuator…), secrets/source-maps/PII in pages and scripts, API surface, CORS, software versions, **directory listing**, and **debug-mode / verbose-error disclosure**. Missing security headers are listed separately as hardening advice, not as vulnerabilities. A **JavaScript-rendering crawler** maps single-page apps, so inputs that only exist after the browser runs the page are tested too.
3. **Template engine** — specific known-CVE checks in the community Nuclei template format, interpreted safely by SEER's own engine and **refreshed every 24 hours**.
4. **Active testing** (opt-in per target) — confirms SQL injection (error-based, blind boolean, UNION, and blind time-based across MySQL/PostgreSQL/SQL Server/Oracle), command injection (Unix and Windows), template injection, path traversal, reflected and stored XSS, XXE, **blind SSRF and blind XXE confirmed by an out-of-band callback**, host-header injection, unauthenticated record exposure, login weaknesses, open redirects, header injection and stack-trace disclosure — **confirming, never exploiting**. These run against **API endpoints and JSON bodies** (read from the OpenAPI spec) and, when you provide a test login, against the **signed-in** surface. Scans are time-bounded and report live progress, so they finish fast and never hang.
5. **Code scanning** — static analysis of source (taint analysis for Python; rules for JavaScript/TypeScript, PHP, Java, Kotlin, Ruby, Go, C#), hard-coded secrets, vulnerable dependencies (OSV), and Docker, Compose, nginx, Kubernetes and Terraform misconfigurations.
6. **Other engines** — optional OWASP ZAP integration; import of Nessus, Trivy and ZAP reports.

Findings are ranked by what matters to *your* organization — known exploitation, internet exposure, asset criticality, live attacks against the asset — and come with deadlines a small team can meet.

## Requirements

Install these before you start:

- **Docker Engine with Compose v2.** On Windows or macOS, [Docker Desktop](https://www.docker.com/products/docker-desktop/) includes both. On Windows, Docker Desktop requires **WSL2** (Docker Desktop will prompt you to enable it if it isn't already).
- **Git**, to clone the repository.
- **Node.js 20.19+ or 22.12+** (with npm), to build the dashboard before starting SEER.
- **4 CPU cores and 8 GB RAM minimum** for the core stack (API, database, frontend, scanning engines). Give Docker at least this much if you're on Docker Desktop, where resources are capped separately from the host.
- **~10 GB free disk space** for images, the database and scan data; more if you expect a large volume of events or long-term retention.
- **A reachable hostname or IP** for the machine SEER runs on (used for TLS and for agents/log shippers to reach it).
- **Python 3** (only if generating secrets locally the way the Quick start below shows — any machine with Python works, it doesn't need to be the SEER host).

Optional, only if you turn on AI alert explanations:

- **+8 GB RAM** on top of the above for the default 7B model (16 GB total recommended) on a CPU-only host, or any modern **GPU** for faster responses — see [AI features](#ai-features-optional) below for lighter model options on smaller boxes.

SEER itself is tested on Linux hosts and on Windows via Docker Desktop/WSL2. The optional Windows monitoring agent runs natively on Windows (PowerShell) outside of Docker.

## Quick start

Requires **Docker with Compose v2**.

```bash
git clone https://github.com/Nene-stacy/SEER.git
cd SEER
```

Create `.env` in the project root with where SEER should be reachable:

```ini
SEER_BIND_IP=0.0.0.0
SEER_SITE_ADDRESS=<your hostname or the server IP>
```

No passwords or keys go in `.env`. On first start SEER generates its own (the database password, the key that signs sign-ins, and the key that encrypts stored credentials) and keeps them in a Docker volume of their own, `seer_secrets`. Back that volume up with the database; `./backup.sh` does both.

```bash
# build the dashboard (needed once, and again after any frontend change)
cd frontend && npm ci && npm run build && cd ..

# start SEER
docker compose up -d --build
```

Open `https://<SEER_SITE_ADDRESS>` and choose **Create account**: enter your organization's name, your email and a password, and you are signed in as its administrator. Invite your team from **Users**. After that first account, sign-up closes and people join by invitation, unless you set `SEER_ALLOW_SIGNUP=true` to let several companies sign up on one SEER. Full steps are in [docs/02-install.md](docs/02-install.md).

### Email (optional)

SEER runs fully without email. Email only changes how links reach people:

| | With email set up | Without email |
|---|---|---|
| Inviting a user | SEER emails them the invitation | You get the link on screen, with a **Copy** button, and pass it on yourself |
| Forgotten password | **Forgot your password?** emails a reset link | An admin opens **Users**, chooses **Reset password**, and passes the link on |
| Alert notifications | Sent by email (and SMS, if set up) | Not sent; alerts are in the dashboard |

To turn it on, give SEER a mailbox to send from. This is SEER's own sender address, set once by whoever runs the server, not the admin's or the users' email. Use a dedicated address such as `seer@yourcompany.com`, not a personal inbox. Add to `.env`:

```ini
SEER_PUBLIC_URL=https://<SEER_SITE_ADDRESS>   # the address in links people open
SMTP_HOST=smtp.yourprovider.com
SMTP_PORT=587
SMTP_USERNAME=seer@yourcompany.com
SMTP_PASSWORD=<the mailbox's password or app password>
SMTP_FROM=seer@yourcompany.com
```

Then run `docker compose up -d --force-recreate api`. Gmail works for testing (it needs an [app password](https://myaccount.google.com/apppasswords) and limits how many emails a day it sends). For a company, use your own mail provider (Microsoft 365, Google Workspace) or a sending service such as Brevo, Mailgun or Amazon SES.

### AI features (optional)

SEER can read every Medium-and-above alert and explain, in plain language, what it probably is and what to do — using a **local** model, so alert data never leaves your server. To run it, bring the stack up with the `ai` profile:

```bash
docker compose --profile ai up -d --build
```

This starts a bundled Ollama and **downloads the model automatically on first start** (`qwen2.5:7b-instruct` by default, ~4.7 GB) — no manual pull. Anyone who clones SEER gets the AI feature with this one command; the model lives in a Docker volume, so later starts are instant. The 7B model gives noticeably deeper analysis than a tiny model and needs roughly **16 GB of RAM** on a CPU-only host, or any modern GPU.

- **No AI:** a plain `docker compose up -d --build` runs everything except the model; the AI panels simply show as unavailable. Set `AI_ENABLED=false` to hide them.
- **Smaller box:** set `OLLAMA_MODEL=qwen2.5:3b-instruct` (or `qwen3:0.6b`) in `.env` for lower memory use, at some cost to analysis quality.
- **GPU box or shared Ollama:** point `OLLAMA_BASE_URL` at an Ollama running on the host or another machine and drop the `--profile ai`.

Ollama is never exposed outside the stack — only SEER's API talks to it.

## Architecture

```
            ┌─────────────┐      HTTPS      ┌──────────────┐
  Browser ──►   Caddy     ├────────────────►│   FastAPI    │
            │  (TLS, proxy)│                 │   backend    │
            └─────────────┘                 └──────┬───────┘
                                                   │
             log shippers / agent ───► /ingest ────┤
                                                   │
                                   ┌───────────────┼───────────────┐
                                   ▼               ▼               ▼
                             PostgreSQL        Ollama          scan engines
                          (events, alerts,   (local LLM for   (web / network /
                           findings, tenants) alert readings)   code / host)
```

**Backend** — Python, FastAPI, SQLAlchemy, Alembic, Pydantic.
**Frontend** — React 19, Vite, TypeScript.
**Data** — PostgreSQL. **Edge** — Caddy (automatic TLS). **AI readings** — a local Ollama model, so alert explanations never leave your server. Everything runs under one `docker compose up`.

## Documentation

| Chapter | |
|---|---|
| [What SEER is](docs/01-what-is-seer.md) | overview, roles, multi-tenancy |
| [Installing](docs/02-install.md) | requirements and setup |
| [Configuration](docs/03-configuration.md) | every environment variable |
| [Monitoring](docs/04-monitoring.md) | log sources, agent, detection |
| [Response](docs/05-response.md) | actions, approvals, agent safety |
| [Vulnerability assessment](docs/06-vulnerability-assessment.md) | how scanning works, depth, limits |
| [Security model](docs/07-security-and-safety.md) | what SEER will and will not do |
| [Operating SEER](docs/08-operations.md) | updates, backups, troubleshooting |

## Safety by design

- Every scan target needs an ownership statement; private, loopback and cloud-metadata addresses are refused for web scans.
- Active testing is off by default, enabled per target by an administrator, budgeted, and **confirms rather than exploits**.
- Vulnerability templates are data, never executed code. Uploaded code is analysed, never run.
- Destructive response actions require approval. Agent commands are signed, single-use and expire in ten minutes. Blocks and locks expire on their own.
- Every record is scoped to an organization; one tenant cannot see another's data.

## Credentialed scanning

Give a target a test login and SEER scans the pages behind it. Give a host SSH access and SEER reads its installed packages and flags the vulnerable ones — the ones a port scan cannot see. Credentials are stored encrypted and never shown.

## Honest limits

A clean scan means SEER's checks found nothing, not that a system is secure. Network scanning covers common TCP ports, not every port. Active testing covers the classes listed above, not every bug. Code analysis is deepest for Python. Version matches can be false positives when vendors back-port fixes — each finding states its confidence. SEER is the always-on first line; high-value systems still deserve periodic professional testing. See [the vulnerability chapter](docs/06-vulnerability-assessment.md#what-a-clean-result-does-and-does-not-mean).

## Roadmap

- Governance, risk and compliance (GRC) module mapping findings to controls
- Git repository connection and SARIF import (Semgrep, CodeQL, Bandit)
- Cookie and HTTP-header injection testing
- IDOR / authorisation testing across two signed-in users
- Mobile app scanning (APK/IPA static analysis + backend-API testing); MobSF import
- Windows agent

## Development

```bash
# backend
cd backend && pip install -r requirements.txt && pytest tests

# frontend
cd ../frontend && npm ci && npx tsc -b && npx vite build
```

## Contributing

Contributions are welcome. Open an issue to discuss a change, then send a pull request with tests for anything new. Please keep detection content specific and well-sourced, and never add anything that exploits rather than confirms.

## Security

Please report vulnerabilities in SEER **privately** to the maintainers rather than opening a public issue.

## License

SEER is released under the [GNU General Public License v3.0](LICENSE) — free to use, modify and distribute, including commercially, but any distributed version (including a modified one) must stay open source under the same license and come with its source code. See the [LICENSE](LICENSE) file for the full text.
