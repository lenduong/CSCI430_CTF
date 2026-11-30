#!/usr/bin/env bash
# =============================================================================
# dbbackup.sh - CTF2 Team 6: back up the bank6 database every 10 minutes
#
# On BLUESERVER:
#   sudo bash dbbackup.sh install        # cron job every 10 min + take one backup now
#   sudo bash dbbackup.sh now            # take a backup right now
#   sudo bash dbbackup.sh list           # show backups (newest first) + account counts
#   sudo bash dbbackup.sh restore        # restore the NEWEST backup
#   sudo bash dbbackup.sh restore FILE   # restore a specific backup
#   sudo bash dbbackup.sh uninstall      # remove the cron job (backups are kept)
#
# Backups: /root/ctf6/dbbackup/bank6-YYYYmmdd-HHMM.sql.gz (root-only), last
# KEEP (default 144 = 24 hours) are kept. Restore always saves a "pre-restore"
# backup first, so a restore can itself be undone.
# If MySQL root needs a password, put it in /root/.my.cnf:
#   [client]
#   user=root
#   password=THEPASSWORD
# =============================================================================
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"

DB=${DB_NAME:-bank6}
DIR=${BACKUP_DIR:-/root/ctf6/dbbackup}
KEEP=${KEEP:-144}
CRON=/etc/cron.d/ctf6-dbbackup
BIN=/usr/local/sbin/ctf6-dbbackup
ALERTS=/var/log/ctf6-alerts.log

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
good(){ c 32 "[+] $*"; }; info(){ c 36 "[*] $*"; }; warn(){ c 33 "[!] $*"; }; die(){ c 31 "[x] $*"; exit 1; }
[ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash $0 ${1:-}"
mkdir -p "$DIR" && chmod 700 "$DIR" /root/ctf6 2>/dev/null

rows(){ mysql -N -e "SELECT COUNT(*), COALESCE(SUM(balance),0) FROM \`$DB\`.accounts" 2>/dev/null; }

backup(){ # [tag]
  local tag=${1:-} f tmp
  f="$DIR/$DB-$(date +%Y%m%d-%H%M)${tag:+-$tag}.sql.gz"; tmp="$f.part"
  local err="$DIR/last-error.log"
  if mysqldump --single-transaction --add-drop-table "$DB" 2>"$err" | gzip > "$tmp" \
     && gzip -dc < "$tmp" | grep -c 'CREATE TABLE' >/dev/null; then
    mv "$tmp" "$f"; chmod 600 "$f"
    ls -1t "$DIR"/"$DB"-*.sql.gz 2>/dev/null | grep -v -- '-pre-restore' | tail -n +$((KEEP+1)) | xargs -r rm -f
    echo "$f"
  else
    rm -f "$tmp"; echo "$(date '+%F %T') DBBACKUP FAILED (mysqldump of $DB): $(head -c 300 "$err")" >> "$ALERTS"
    { echo "mysqldump error:"; cat "$err"; } >&2; return 1
  fi
}

case "${1:-help}" in
  install)
    command -v mysqldump >/dev/null || die "mysqldump not found"
    mysql -N -e "SELECT 1 FROM \`$DB\`.accounts LIMIT 1" >/dev/null 2>&1 || die "cannot read $DB.accounts as root (DB down, or root needs a password in /root/.my.cnf)"
    install -m 755 "$(readlink -f "$0")" "$BIN"
    printf '# CTF2 team 6: bank6 DB backup every 10 min (dbbackup.sh)\nSHELL=/bin/bash\n*/10 * * * * root %s now >/dev/null 2>&1\n' "$BIN" > "$CRON"
    chmod 644 "$CRON"
    systemctl is-active --quiet cron 2>/dev/null || service cron start >/dev/null 2>&1 || warn "cron does not seem to be running: sudo service cron start"
    f=$(backup) && good "first backup: $f" || die "first backup failed"
    good "cron installed ($CRON): every 10 min, keeping the last $KEEP backups in $DIR" ;;
  now)
    f=$(backup) && good "backup: $f ($(du -h "$f" | cut -f1))" || die "backup failed" ;;
  list)
    info "live DB now: accounts / total balance = $(rows || echo 'unreadable')"
    ls -1t "$DIR"/*.sql.gz 2>/dev/null | head -${2:-20} | while read -r f; do
      printf '  %s  %6s\n' "$(basename "$f")" "$(du -h "$f" | cut -f1)"
    done
    [ -f "$CRON" ] && info "cron: $(tail -1 "$CRON")" || warn "cron job not installed" ;;
  restore)
    f=${2:-$(ls -1t "$DIR"/"$DB"-*.sql.gz 2>/dev/null | grep -v -- '-pre-restore' | head -1)}
    [ -n "$f" ] && [ -f "$f" ] || { [ -f "$DIR/$f" ] && f="$DIR/$f" || die "no backup found (${2:-newest})"; }
    gzip -dc < "$f" | grep -c 'CREATE TABLE' >/dev/null || die "$f does not look like a valid dump"
    info "live DB now: accounts / total balance = $(rows || echo 'unreadable')"
    pre=$(backup pre-restore) && info "saved current DB first: $pre" || warn "could not save the current DB first (it may be gone already)"
    mysql -e "CREATE DATABASE IF NOT EXISTS \`$DB\`" && gzip -dc < "$f" | mysql "$DB" || die "restore failed"
    echo "$(date '+%F %T') DB RESTORED from $f" >> "$ALERTS"
    good "restored $DB from $(basename "$f"): accounts / total balance = $(rows)"
    [ -n "${pre:-}" ] && info "undo: sudo bash $0 restore $pre" ;;
  uninstall)
    rm -f "$CRON" && good "cron job removed (backups kept in $DIR)" ;;
  *) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
