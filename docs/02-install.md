# 2. Installing SEER

## Requirements

- A Linux server, or Windows/macOS with Docker Desktop, with Docker and Docker
  Compose v2.
- About 4 GB RAM and 10 GB disk to start.
- Optional: [Ollama](https://ollama.com) for the local AI assistant. SEER
  works without it (`AI_ENABLED=false`).
- To scan things *outside* the machine SEER runs on, the machine must be able
  to reach them. To fetch the daily vulnerability-template update and CVE
  data (OSV, NVD, CISA), it needs outbound internet.

## Steps

1. Get the code.

   ```bash
   git clone https://github.com/Nene-stacy/SEER.git
   cd SEER
   ```

2. Create a `.env` file in the project root:

   ```ini
   SEER_BIND_IP=<the address SEER should listen on, e.g. 0.0.0.0 or a LAN IP>
   SEER_SITE_ADDRESS=<seer.example.com, or the server's IP>
   ```

   No secrets go in it. On first start the `secrets` service generates the
   database password, the key that signs sign-ins and the key that encrypts
   stored credentials, and keeps them in the `seer_secrets` Docker volume.
   They are created once and never replaced.

   Back that volume up together with the database (`./backup.sh` does
   both). Losing it loses the encryption key, and stored integration
   credentials can then not be read again.

   **Upgrading an install that keeps its secrets in `.env`:** leave them
   there for the first start. SEER copies them into the volume rather than
   generating new ones, because the database was created with that password
   and your credentials are encrypted with that key. Once SEER is running,
   you can remove them from `.env`.

3. Build the dashboard, then start everything. The dashboard is built once
   on the host (Node.js 20.19+ or 22.12+), and again after any frontend change.

   ```bash
   cd frontend && npm ci && npm run build && cd ..
   docker compose up -d --build
   ```

   This starts the database, applies migrations (the `migrate` service),
   starts the API, and starts Caddy, which serves SEER over HTTPS: the
   public landing page at `/`, and the dashboard at `/app`.

4. Open `https://<SEER_SITE_ADDRESS>`.

   - With a public DNS name pointing at the server and `SEER_ACME_EMAIL` set,
     Caddy gets a real Let's Encrypt certificate automatically.
   - Otherwise Caddy issues its own certificate. Browsers warn once; agents
     are given the matching root certificate when they are installed.

5. Create your account. Choose **Create account** on the landing page and
   enter your organization's name, your email and a password of at least
   12 characters. You become the organization's administrator and are
   signed straight in. Then set up two-step sign-in under Settings and
   invite your team from there.

   The first account on a new install can always be created. After that,
   the form is closed: your team joins by invitation, and nobody else who
   can reach the server can create an organization on it. To let several
   companies sign up on one SEER, set `SEER_ALLOW_SIGNUP=true` in `.env`
   (see [Configuration](03-configuration.md#accounts)).

## Updating an existing install

Replace the changed files, then:

```bash
cd frontend && npm run build && cd ..
docker compose up -d --build
```

The `migrate` service applies database changes before the API starts. Your
data lives in the `seer_postgres_data` volume and is not touched by a rebuild.

## Optional components

| Component | How to enable |
|-----------|---------------|
| Local AI | run Ollama; set `OLLAMA_BASE_URL`, `OLLAMA_MODEL`; set `AI_ENABLED=true` |
| OWASP ZAP | run a ZAP daemon; set `SEER_ZAP_URL` and `SEER_ZAP_API_KEY` |
| Live NVD lookups | set `NVD_API_KEY` (free from NIST) |
| Email (invitations, password resets, alerts) | `SEER_PUBLIC_URL` and `SMTP_*`; see [the README](../README.md#email-optional). Without it, SEER shows invitation and reset links for an admin to pass on |
| SMS alerts | `SMS_*` variables, see [Configuration](03-configuration.md) |

Nmap is already inside the SEER image; nothing to install.
