#!/usr/bin/env bash
# OTShield scheduled Postgres backup.
#
# Runs inside the `pg_backup` compose service (same official postgres:18 image
# the DB uses, so no extra third-party image is pulled). On start it takes one
# dump immediately, then repeats every BACKUP_INTERVAL_SECONDS. Each run writes a
# gzipped pg_dump to /backups and prunes dumps older than BACKUP_RETENTION_DAYS.
#
# The /backups directory is a host bind-mount (./backups on the VM), so dumps
# survive `docker compose down` and can be copied off the box (or to GCS) out of
# band. Restore with:
#   gunzip -c otshield-YYYYmmdd-HHMMSS.sql.gz | \
#     docker compose exec -T postgres psql -U "$DB_USERNAME" -d "$DB_NAME"
#
# Required env (supplied by docker-compose from .env):
#   DB_NAME, DB_USERNAME, DB_PASSWORD
# Optional env (with defaults):
#   BACKUP_INTERVAL_SECONDS (default 86400 = daily)
#   BACKUP_RETENTION_DAYS   (default 14)
#   BACKUP_DIR              (default /backups)
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/backups}"
INTERVAL="${BACKUP_INTERVAL_SECONDS:-86400}"
RETENTION="${BACKUP_RETENTION_DAYS:-14}"

export PGPASSWORD="${DB_PASSWORD}"

mkdir -p "${BACKUP_DIR}"

log() { echo "[pg_backup $(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*"; }

take_backup() {
  local stamp file tmp
  stamp="$(date -u '+%Y%m%d-%H%M%S')"
  file="${BACKUP_DIR}/otshield-${stamp}.sql.gz"
  tmp="${file}.partial"

  log "starting dump of '${DB_NAME}' -> ${file}"
  # --clean --if-exists makes the dump self-restoring onto an existing DB.
  if pg_dump -h postgres -U "${DB_USERNAME}" -d "${DB_NAME}" \
        --clean --if-exists --no-owner --no-privileges \
      | gzip -c > "${tmp}"; then
    mv "${tmp}" "${file}"
    log "dump complete ($(du -h "${file}" | cut -f1))"
  else
    rm -f "${tmp}"
    log "ERROR: dump failed; previous backups left intact"
    return 1
  fi

  # Rotation: delete gzipped dumps older than the retention window.
  find "${BACKUP_DIR}" -name 'otshield-*.sql.gz' -type f \
       -mtime "+${RETENTION}" -print -delete | while read -r old; do
    log "pruned old backup ${old}"
  done
}

log "backup loop started (interval=${INTERVAL}s retention=${RETENTION}d dir=${BACKUP_DIR})"
while true; do
  take_backup || log "backup run failed; will retry next cycle"
  sleep "${INTERVAL}"
done
