#!/usr/bin/env bash
#
# Back up and restore SEER.
#
# Retention stops the disk filling. It does nothing about a failed disk, a
# deleted volume, or an upgrade that goes wrong, and SEER holds the record
# of what happened on a network -- which is exactly the thing an attacker
# would like to erase. This takes a copy that can be carried off the
# machine.
#
#   ./backup.sh backup                      write a dated archive into ./backups
#   ./backup.sh restore <file>              restore the database (destructive, asks first)
#   ./backup.sh restore-secrets <file>      restore SEER's generated secrets
#   ./backup.sh list                        show what is there
#
set -euo pipefail

cd "$(dirname "$0")"

DIRECTORY="${SEER_BACKUP_DIR:-./backups}"
KEEP="${SEER_BACKUP_KEEP:-14}"
STAMP="$(date +%Y%m%d-%H%M%S)"

# From .env when set there, otherwise SEER's default. (A plain "|| echo"
# after a pipe never runs: the pipe succeeds even when grep finds nothing.)
setting() {
    local value
    value="$(grep -E "^$1=" .env 2>/dev/null | tail -n 1 | cut -d= -f2- || true)"
    echo "${value:-$2}"
}
database_user() { setting POSTGRES_USER seer; }
database_name() { setting POSTGRES_DB seer; }

case "${1:-backup}" in
backup)
    mkdir -p "$DIRECTORY"
    target="$DIRECTORY/seer-$STAMP.sql.gz"

    echo "Backing up the database..."
    # --clean so the restore replaces what is there rather than colliding
    # with it.
    docker compose exec -T db pg_dump \
        --username "$(database_user)" \
        --dbname "$(database_name)" \
        --clean --if-exists \
        | gzip > "$target"

    # The keys are not in the database. Without the encryption key the
    # stored integration credentials cannot be read back, so a backup
    # without it is only half a backup. SEER generates its keys into the
    # seer_secrets volume; older installs may still keep them in .env.
    secrets_file="$DIRECTORY/seer-$STAMP.secrets.tar.gz"
    docker compose run --rm --no-deps -T --entrypoint tar secrets \
        -C /run/seer-secrets -cf - . | gzip > "$secrets_file"
    chmod 600 "$secrets_file"

    if [ -f .env ]; then
        cp .env "$DIRECTORY/seer-$STAMP.env"
        chmod 600 "$DIRECTORY/seer-$STAMP.env"
    fi

    echo "Wrote $target ($(du -h "$target" | cut -f1))"
    echo "Wrote $secrets_file  — keep this somewhere safe, it holds SEER's keys."
    [ -f .env ] && echo "Wrote $DIRECTORY/seer-$STAMP.env  — your settings; keep it safe too."

    # Keep the last few, so this can run nightly without filling the disk
    # it was meant to protect.
    ls -1t "$DIRECTORY"/seer-*.sql.gz 2>/dev/null | tail -n "+$((KEEP + 1))" | xargs -r rm --
    ls -1t "$DIRECTORY"/seer-*.env 2>/dev/null | tail -n "+$((KEEP + 1))" | xargs -r rm --
    ls -1t "$DIRECTORY"/seer-*.secrets.tar.gz 2>/dev/null | tail -n "+$((KEEP + 1))" | xargs -r rm --
    ;;

restore)
    file="${2:-}"
    [ -f "$file" ] || { echo "Usage: ./backup.sh restore <file.sql.gz>"; exit 1; }

    echo "This replaces everything currently in the SEER database with the"
    echo "contents of $file."
    read -r -p "Type RESTORE to continue: " confirmation
    [ "$confirmation" = "RESTORE" ] || { echo "Nothing was changed."; exit 1; }

    gunzip -c "$file" | docker compose exec -T db psql \
        --username "$(database_user)" \
        --dbname "$(database_name)"

    echo "Restored. Restarting SEER..."
    docker compose restart api
    echo "Done. If this backup came from an older version, run:"
    echo "  docker compose run --rm migrate"
    ;;

restore-secrets)
    file="${2:-}"
    [ -f "$file" ] || { echo "Usage: ./backup.sh restore-secrets <file.secrets.tar.gz>"; exit 1; }

    echo "This replaces SEER's keys with the ones in $file. Use it when moving"
    echo "SEER to a new machine, together with the database backup taken at"
    echo "the same time: the keys and the database belong together."
    read -r -p "Type RESTORE to continue: " confirmation
    [ "$confirmation" = "RESTORE" ] || { echo "Nothing was changed."; exit 1; }

    gunzip -c "$file" | docker compose run --rm --no-deps -T --entrypoint tar secrets \
        -C /run/seer-secrets -xf -

    echo "Keys restored. Restarting SEER..."
    docker compose up -d --force-recreate api
    ;;

list)
    ls -lht "$DIRECTORY"/seer-*.sql.gz 2>/dev/null || echo "No backups in $DIRECTORY yet."
    ;;

*)
    echo "Usage: ./backup.sh [backup|restore <file>|list]"
    exit 1
    ;;
esac
