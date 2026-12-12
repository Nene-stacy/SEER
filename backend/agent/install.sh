#!/bin/sh
# SEER agent installer.
#
#   curl -fsSL https://SEER/api/v1/agent/install.sh | \
#     sudo SEER_URL=https://SEER SEER_KEY=<device key> sh
#
# Optional:
#   SEER_CA_FILE=/path/to/ca.crt   trust SEER's own certificate authority
#   SEER_FULL_VISIBILITY=1         let the agent see everything on the server:
#                                  other users' programs, SSH key files, sudo
#                                  rules and cron jobs. Grants two read-only
#                                  rights; see the README. (SEER_PROCESS_ATTRIBUTION=1
#                                  is the older name for the same option.)
#   SEER_RESPONSE=1                let SEER respond to attacks on this server
#                                  (block an IP, lock an account, end a session)
#                                  through a small root helper that checks SEER's
#                                  signature on every command. It does nothing
#                                  until an administrator switches response on
#                                  for this device in SEER.
#   SEER_PROTECT=ip,cidr,...       addresses the helper must never block (your
#                                  office, VPN, monitoring)
#   UNINSTALL=1                    remove the agent
#
# What it does: downloads the agent from your SEER server and checks its
# checksum, creates a dedicated unprivileged user, writes the configuration
# (readable only by that user), installs a hardened systemd service, starts
# it, and then proves the connection to SEER.
set -eu

BIN=/usr/local/bin/seer-agent
CONF_DIR=/etc/seer-agent
STATE_DIR=/var/lib/seer-agent
UNIT=/etc/systemd/system/seer-agent.service
RESPONDER_UNIT=/etc/systemd/system/seer-responder.service
USER_NAME=seer-agent

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root (put sudo before sh)."
[ "$(uname -s)" = "Linux" ] || die "this installer supports Linux only."

if [ "${UNINSTALL:-0}" = "1" ]; then
  # Lift everything SEER added before removing the helper that can.
  [ -x "$BIN" ] && [ -f "$CONF_DIR/responder.json" ] && "$BIN" responder-reset || true
  systemctl disable --now seer-responder 2>/dev/null || true
  systemctl disable --now seer-agent 2>/dev/null || true
  rm -rf "$UNIT" "$UNIT.d" "$RESPONDER_UNIT" "$RESPONDER_UNIT.d" "$BIN"
  rm -rf "$CONF_DIR" "$STATE_DIR" /var/lib/seer-responder
  systemctl daemon-reload 2>/dev/null || true
  id "$USER_NAME" >/dev/null 2>&1 && userdel "$USER_NAME" 2>/dev/null || true
  say "SEER agent removed. The device stays registered in SEER until you disconnect it there."
  exit 0
fi

[ -n "${SEER_URL:-}" ] || die "set SEER_URL, e.g. SEER_URL=https://seer.yourcompany.com"
[ -n "${SEER_KEY:-}" ] || die "set SEER_KEY to this device's key (shown once in SEER)."

SEER_URL=$(printf '%s' "$SEER_URL" | sed 's:/*$::')

case "$SEER_URL" in
  https://*) ;;
  http://localhost*|http://127.0.0.1*) ;;
  *) die "SEER_URL must start with https:// (the device key must not travel unencrypted)." ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required."
command -v systemctl >/dev/null 2>&1 || die "systemd is required."
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required."

case "$(uname -m)" in
  x86_64|amd64) TARGET=linux-amd64 ;;
  aarch64|arm64) TARGET=linux-arm64 ;;
  *) die "unsupported CPU: $(uname -m)" ;;
esac

# Trust SEER's own certificate authority (e.g. Caddy's internal CA).
CURL="curl -fsSL --proto =https,http --tlsv1.2"
CA_LINE=""
if [ -n "${SEER_CA_FILE:-}" ]; then
  [ -r "$SEER_CA_FILE" ] || die "cannot read SEER_CA_FILE=$SEER_CA_FILE"
  install -d -m 0755 "$CONF_DIR"
  install -m 0644 "$SEER_CA_FILE" "$CONF_DIR/ca.crt"
  CURL="$CURL --cacert $CONF_DIR/ca.crt"
  CA_LINE=$(printf '  "ca_file": "%s/ca.crt",\n' "$CONF_DIR")
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

say "Downloading the agent from $SEER_URL ..."
$CURL -o "$TMP/seer-agent" "$SEER_URL/api/v1/agent/download/$TARGET" \
  || die "download failed. Is the address right, and does this server trust SEER's certificate? (see SEER_CA_FILE)"
$CURL -o "$TMP/seer-agent.sha256" "$SEER_URL/api/v1/agent/download/$TARGET.sha256" \
  || die "could not download the checksum."

EXPECTED=$(cut -d' ' -f1 "$TMP/seer-agent.sha256")
ACTUAL=$(sha256sum "$TMP/seer-agent" | cut -d' ' -f1)
[ -n "$EXPECTED" ] && [ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch: the download is damaged or was tampered with. Nothing was installed."

# A dedicated user that can read logs but nothing else.
if ! id "$USER_NAME" >/dev/null 2>&1; then
  NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
  useradd --system --no-create-home --shell "$NOLOGIN" "$USER_NAME"
fi
for group in adm systemd-journal; do
  getent group "$group" >/dev/null 2>&1 && usermod -aG "$group" "$USER_NAME" || true
done

systemctl stop seer-agent 2>/dev/null || true
install -m 0755 -o root -g root "$TMP/seer-agent" "$BIN"

install -d -m 0750 -o root -g "$USER_NAME" "$CONF_DIR"
install -d -m 0750 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"

umask 027
cat > "$CONF_DIR/config.json" <<CONFIG
{
  "server_url": "$SEER_URL",
  "api_key": "$SEER_KEY",
$CA_LINE  "state_dir": "$STATE_DIR"
}
CONFIG
chown root:"$USER_NAME" "$CONF_DIR/config.json"
chmod 0640 "$CONF_DIR/config.json"

cat > "$UNIT" <<'SERVICE'
[Unit]
Description=SEER agent (log collection for SEER)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/seer-agent run
User=seer-agent
Group=seer-agent
SupplementaryGroups=adm
Restart=always
RestartSec=5
# The agent only reads logs and talks to SEER. Keep it that way.
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/seer-agent
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service
MemoryMax=256M

[Install]
WantedBy=multi-user.target
SERVICE


# The response helper (optional). It is the only root part of SEER and does
# only what SEER signs. See the README.
if [ "${SEER_RESPONSE:-0}" = "1" ]; then
  say "Setting up the response helper ..."

  KEY_JSON=$($CURL "$SEER_URL/api/v1/agent/signing-key") || die "could not fetch SEER's command-signing key."
  PUBLIC_KEY=$(printf '%s' "$KEY_JSON" | sed -n 's/.*"public_key" *: *"\([A-Za-z0-9+\/=]*\)".*/\1/p')
  [ "${#PUBLIC_KEY}" -eq 44 ] || die "SEER returned an unexpected signing key."

  DEVICE=${SEER_KEY%%.*}
  PROTECT_JSON="[]"
  if [ -n "${SEER_PROTECT:-}" ]; then
    PROTECT_JSON="[$(printf '%s' "$SEER_PROTECT" | tr -d ' ' | sed 's/[^A-Za-z0-9.:\/,]//g; s/,/","/g; s/^/"/; s/$/"/')]"
  fi

  umask 077
  cat > "$CONF_DIR/responder.json" <<RESPONDER
{
  "public_key": "$PUBLIC_KEY",
  "device": "$DEVICE",
  "server_url": "$SEER_URL",
  "protected": $PROTECT_JSON,
  "min_uid": 1000
}
RESPONDER
  chown root:root "$CONF_DIR/responder.json"
  chmod 0600 "$CONF_DIR/responder.json"
  umask 027

  cat > "$RESPONDER_UNIT" <<'RESPONDERUNIT'
[Unit]
Description=SEER response helper (acts only on commands signed by SEER)
After=network-online.target

[Service]
ExecStart=/usr/local/bin/seer-agent responder
User=root
Restart=always
RestartSec=5
StateDirectory=seer-responder
StateDirectoryMode=0700
# Only what it needs: change firewall rules, change accounts, end sessions
# and malicious programs (fingerprinting them needs CAP_SYS_PTRACE), and
# move malware into quarantine from the folders where it is found. The
# system's own programs (/usr, /boot) stay read-only; /tmp is the real one,
# because that is where malware usually sits.
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID CAP_SYS_PTRACE
ProtectSystem=strict
ReadWritePaths=/etc /var/lib/seer-responder /run /tmp /var/tmp /dev/shm /home -/root -/opt -/srv -/var/www -/usr/local
ProtectHome=no
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
MemoryMax=128M

[Install]
WantedBy=multi-user.target
RESPONDERUNIT

  RESPONSE_ENABLED=1
fi

# Seeing other users' programs, root's SSH keys, the sudo rules and the
# cron spool needs two read-only rights, so it is opt-in and kept in its
# own file where it is easy to see and remove.
DROPIN_DIR="$UNIT.d"
if [ "${SEER_FULL_VISIBILITY:-${SEER_PROCESS_ATTRIBUTION:-0}}" = "1" ]; then
  mkdir -p "$DROPIN_DIR"
  cat > "$DROPIN_DIR/attribution.conf" <<'DROPIN'
# Lets the SEER agent read files and process details it could not otherwise
# see (SSH keys, sudo rules, cron jobs, which program owns a connection).
# CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH only allow reading; they do not
# allow changing anything.
[Service]
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
DROPIN
  say "Full visibility enabled (see $DROPIN_DIR/attribution.conf)."
else
  rm -f "$DROPIN_DIR/attribution.conf"
  rmdir "$DROPIN_DIR" 2>/dev/null || true
fi

systemctl daemon-reload
if [ "${RESPONSE_ENABLED:-0}" = "1" ]; then
  systemctl enable --now seer-responder
fi
systemctl enable --now seer-agent

say ""
say "Checking the connection to SEER ..."
sleep 2

if command -v runuser >/dev/null 2>&1; then
  RUN_AS="runuser -u $USER_NAME --"
else
  RUN_AS="sudo -u $USER_NAME"
fi

if $RUN_AS "$BIN" -config "$CONF_DIR/config.json" check; then
  say ""
  say "Done. Open the device in SEER: it shows as connected once SEER has received the agent's first heartbeat."
else
  say ""
  say "The agent is installed but could not confirm the connection. See: journalctl -u seer-agent -n 30"
  exit 1
fi
