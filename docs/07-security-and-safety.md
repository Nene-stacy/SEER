# 7. Security and safety model

SEER holds sensitive data and can take actions, so it is built defensively.

## Accounts

- Passwords are stored hashed. Two-step sign-in (authenticator app) is
  available; backup codes are stored only as hashes.
- Failed sign-ins are counted and slowed down; accounts can be locked.
- Changing a password or deactivating an account signs the person out
  everywhere at once.
- Roles: `ORG_ADMIN`, `ANALYST`, `VIEWER`. Sensitive actions require
  `ORG_ADMIN`.

## Data isolation

Every table is scoped by organization, and queries filter on the
organization of the signed-in user or device key, never on client-supplied
values.

## Secrets

Stored integration credentials are encrypted with `INTEGRATION_ENCRYPTION_KEY`, which SEER generates on first start and keeps in the `seer_secrets` volume, apart from the code and from `.env`.
Device keys are shown once and stored hashed. Secrets found in scanned code
are masked in findings.

## Scanning safety

- Ownership statement required for every target.
- Private, loopback and cloud-metadata addresses refused for web scans.
- Active testing is opt-in, per target, budgeted, and confirms rather than
  exploits.
- Template engine is data-only: no code execution, requests pinned to the
  target host.
- Uploaded code archives are validated and size-limited; code is analysed,
  never executed.
- Nmap runs as a connect scan with no raw sockets and no scripts.

## Response safety

See [Response](05-response.md): approvals, signed single-use commands,
protected networks, automatic expiry.

## Auditing

Sign-ins, configuration changes, scans, approvals and actions are recorded in
the audit log.

## Reporting a vulnerability in SEER

Please report security issues privately to the maintainers rather than
opening a public issue. Add a `SECURITY.md` with a contact address before
publishing the repository.
