#!/usr/bin/env bash
# =============================================================================
# setup-bank.sh  -  CTF2 Team 6 blueserver: get Milestone 1 + 2 working
#
# Milestone 1: register.php creates an account, login.php accepts it and
#              serves a cookie.
# Milestone 2: manage.php deposit / withdraw / balance / close all work
#              (plus logout.php).
#
# This redeploys the hardened bank app we built in CTF1 (PDO prepared
# statements, password_hash, random PHP session cookie, IP-bound sessions,
# atomic withdraw). login.php and manage.php are the exact versions from
# hardening/COMMANDS.md; db.php / register.php / logout.php are rebuilt to
# match them.
#
# SAFE FOR SPHERE: no iptables, no firewall, no sshd / network changes.
# The only things touched are /var/www/html (backed up first), a NEW MySQL
# database + user, and Apache/MariaDB being started.
#
# Usage (on blueserver):
#   sudo bash setup-bank.sh check      # test the CURRENT app, change nothing
#   sudo bash setup-bank.sh install    # backup, deploy our app, then test
#   sudo bash setup-bank.sh test       # re-run the M1/M2 test any time
#   sudo bash setup-bank.sh restore    # put the most recent backup back
# =============================================================================
set -uo pipefail

DOCROOT=/var/www/html
DB_NAME=bank6
DB_USER=bank6app
BACKUP_DIR=/root/bank-backups
COOKIE_NAME=BANKSESSID

c_ok(){ printf '\033[32m[PASS]\033[0m %s\n' "$*"; }
c_bad(){ printf '\033[31m[FAIL]\033[0m %s\n' "$*"; }
info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
die(){ printf '\033[31m[!]\033[0m %s\n' "$*"; exit 1; }

need_root(){ [ "$(id -u)" -eq 0 ] || die "Run with sudo: sudo bash $0 $MODE"; }

# start + enable a service without assuming systemd works
svc_up(){
  local s="$1"
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q "^$s"; then
    systemctl enable "$s" >/dev/null 2>&1 || true
    systemctl start "$s" >/dev/null 2>&1 || systemctl restart "$s" >/dev/null 2>&1 || true
  fi
  service "$s" status >/dev/null 2>&1 || service "$s" start >/dev/null 2>&1 || true
}
svc_reload_apache(){
  apache2ctl configtest >/dev/null 2>&1 || { apache2ctl configtest; die "Apache config broken, not reloading"; }
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet apache2 2>/dev/null; then
    systemctl reload apache2
  else
    service apache2 reload >/dev/null 2>&1 || service apache2 restart >/dev/null 2>&1 || apache2ctl -k graceful
  fi
}

server_ip(){ hostname -I 2>/dev/null | awk '{print $1}'; }

# -----------------------------------------------------------------------------
# TEST: the exact flow the grader runs. Uses a throwaway account, closes it.
# -----------------------------------------------------------------------------
run_tests(){
  command -v curl >/dev/null || die "curl missing (apt-get install -y curl)"
  local ip host u p jar fails=0 r
  ip=$(server_ip); host="${ip:-localhost}"
  u="m${RANDOM}${RANDOM}"; p="pw$RANDOM"
  jar=$(mktemp)
  info "Testing http://$host/ as user=$u"

  r=$(curl -s -m 10 "http://$host/register.php?user=$u&pass=$p"); echo "    register -> $r"
  if echo "$r" | grep -qiE 'error|fail|exist|denied|invalid' || [ -z "$r" ]; then c_bad "M1 register"; fails=$((fails+1)); else c_ok "M1 register"; fi

  r=$(curl -s -m 10 -c "$jar" "http://$host/login.php?user=$u&pass=$p"); echo "    login    -> $r"
  # curl writes HttpOnly cookies as "#HttpOnly_host ..." lines, so only skip "# " comments
  local ck; ck=$(awk -F'\t' '!/^# / && NF>=7{print $6}' "$jar" | head -1)
  if [ -n "$ck" ] && ! echo "$r" | grep -qiE 'error|fail|bad|invalid'; then
    c_ok "M1 login + cookie ($ck)"
  else c_bad "M1 login + cookie"; fails=$((fails+1)); fi

  r=$(curl -s -m 10 -b "$jar" -c "$jar" "http://$host/manage.php?action=deposit&amount=10"); echo "    deposit 10    -> $r"
  echo "$r" | grep -q 'balance=10\b' && c_ok "M2 deposit" || { c_bad "M2 deposit (want balance=10)"; fails=$((fails+1)); }

  r=$(curl -s -m 10 -b "$jar" -c "$jar" "http://$host/manage.php?action=withdraw&amount=3"); echo "    withdraw 3    -> $r"
  echo "$r" | grep -q 'balance=7\b' && c_ok "M2 withdraw" || { c_bad "M2 withdraw (want balance=7)"; fails=$((fails+1)); }

  r=$(curl -s -m 10 -b "$jar" -c "$jar" "http://$host/manage.php?action=withdraw&amount=100"); echo "    withdraw 100  -> $r"
  if echo "$r" | grep -q 'balance=7\b' && echo "$r" | grep -qi 'error\|insufficient'; then c_ok "M2 overdraw refused, balance shown"; else c_bad "M2 overdraw (want error + balance=7)"; fails=$((fails+1)); fi

  r=$(curl -s -m 10 -b "$jar" -c "$jar" "http://$host/manage.php?action=balance"); echo "    balance       -> $r"
  echo "$r" | grep -q 'balance=7\b' && c_ok "M2 balance" || { c_bad "M2 balance (want balance=7)"; fails=$((fails+1)); }

  r=$(curl -s -m 10 -b "$jar" -c "$jar" "http://$host/manage.php?action=deposit&amount=-5"); echo "    deposit -5    -> $r"
  echo "$r" | grep -qi 'error' && c_ok "M2 negative deposit refused" || { c_bad "M2 negative deposit accepted"; fails=$((fails+1)); }

  r=$(curl -s -m 10 -b "$jar" -c "$jar" "http://$host/logout.php"); echo "    logout        -> $r"
  r=$(curl -s -m 10 -b "$jar" "http://$host/manage.php?action=balance"); echo "    after logout  -> $r"
  echo "$r" | grep -q 'balance=' && { c_bad "logout (cookie still works)"; fails=$((fails+1)); } || c_ok "logout invalidates cookie"

  : > "$jar"
  curl -s -m 10 -c "$jar" "http://$host/login.php?user=$u&pass=$p" >/dev/null
  r=$(curl -s -m 10 -b "$jar" "http://$host/manage.php?action=close"); echo "    close         -> $r"
  r=$(curl -s -m 10 -c "$jar" "http://$host/login.php?user=$u&pass=$p"); echo "    login closed  -> $r"
  echo "$r" | grep -qiE 'error|bad|fail' && c_ok "M2 close (account gone)" || { c_bad "M2 close (can still log in)"; fails=$((fails+1)); }

  r=$(curl -s -m 10 "http://$host/login.php?user=%27%20OR%20%271%27%3D%271&pass=x"); echo "    SQLi login    -> $r"
  echo "$r" | grep -qi 'ok' && { c_bad "SQL injection logged in!"; fails=$((fails+1)); } || c_ok "SQL injection refused"

  rm -f "$jar"
  echo
  if [ "$fails" -eq 0 ]; then c_ok "ALL CHECKS PASSED - Milestone 1 and 2 are good on http://$host/"; return 0
  else c_bad "$fails check(s) failed"; return 1; fi
}

# -----------------------------------------------------------------------------
# INSTALL
# -----------------------------------------------------------------------------
install_packages(){
  local missing=()
  command -v apache2 >/dev/null || missing+=(apache2)
  command -v mysql   >/dev/null || missing+=(mariadb-server)
  command -v curl    >/dev/null || missing+=(curl)
  ls /etc/apache2/mods-available/php*.load >/dev/null 2>&1 || missing+=(libapache2-mod-php)
  php -m 2>/dev/null | grep -qi '^pdo_mysql$' || missing+=(php-mysql)
  if [ ${#missing[@]} -gt 0 ]; then
    info "Installing missing packages: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}" \
      || { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}"; } \
      || die "apt-get failed. Install by hand: ${missing[*]}"
  else
    info "Apache, MariaDB/MySQL, PHP + pdo_mysql already present"
  fi
  # make sure mod_php is on (and the threaded MPM, which mod_php refuses, is off)
  local phpmod; phpmod=$(ls /etc/apache2/mods-available/php*.load 2>/dev/null | head -1 | xargs -r basename | sed 's/\.load$//')
  if [ -n "$phpmod" ] && ! apache2ctl -M 2>/dev/null | grep -qi php; then
    a2dismod -q mpm_event mpm_worker >/dev/null 2>&1 || true
    a2enmod -q mpm_prefork "$phpmod" >/dev/null 2>&1 || true
  fi
}

backup_docroot(){
  mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
  local f="$BACKUP_DIR/html-$(date +%Y%m%d-%H%M%S).tgz"
  tar -czf "$f" -C "$(dirname "$DOCROOT")" "$(basename "$DOCROOT")" && info "Backed up $DOCROOT -> $f"
  info "Files currently in $DOCROOT (anything unexpected may be a backdoor - check it):"
  ls -la "$DOCROOT" | sed 's/^/      /'
}

setup_db(){
  local pass="$1"
  info "Creating database '$DB_NAME' and limited user '$DB_USER' (existing DBs are not touched)"
  mysql -u root ${MYSQL_ROOT_PASS:+-p"$MYSQL_ROOT_PASS"} <<SQL || die "Could not run mysql as root. If root has a password: sudo MYSQL_ROOT_PASS='xxx' bash $0 install"
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$pass';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$pass';
GRANT SELECT, INSERT, UPDATE, DELETE ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
CREATE TABLE IF NOT EXISTS \`$DB_NAME\`.accounts (
  id        INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username  VARCHAR(64)  NOT NULL UNIQUE,
  pass_hash VARCHAR(255) NOT NULL,
  balance   DECIMAL(15,2) NOT NULL DEFAULT 0.00,
  created   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
SQL
}

write_app(){
  local pass="$1"
  info "Writing app files to $DOCROOT"

  # ---------- db.php : shared helpers ----------
  cat > "$DOCROOT/db.php" <<PHP
<?php
// Shared helpers for the bank app. Holds DB creds -> keep 640 root:www-data.
define('DB_DSN',  'mysql:host=localhost;dbname=$DB_NAME;charset=utf8mb4');
define('DB_USER', '$DB_USER');
define('DB_PASS', '$pass');
define('BIND_SESSION_TO_IP', true);   // anti cookie-replay (CTF1 defense). false = disable.

header('Content-Type: text/plain; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

function db(): PDO {
    static \$pdo = null;
    if (\$pdo === null) {
        \$pdo = new PDO(DB_DSN, DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES   => false,   // real server-side prepares
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }
    return \$pdo;
}

function start_session(): void {
    ini_set('session.use_strict_mode', '1');    // reject made-up session ids
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    ini_set('session.sid_length', '48');
    ini_set('session.sid_bits_per_character', '6');
    session_name('$COOKIE_NAME');
    session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
    session_start();
}

function out(string \$s): void { echo \$s, "\n"; }

// only accept plain string params (blocks user[]=x type juggling)
function param(string \$k): ?string {
    \$v = \$_GET[\$k] ?? \$_POST[\$k] ?? null;
    return is_string(\$v) ? \$v : null;
}

set_exception_handler(function (\$e) {
    error_log('bank app: ' . \$e->getMessage());
    http_response_code(500);
    out('error=server_error');
});
PHP

  # ---------- register.php ----------
  cat > "$DOCROOT/register.php" <<'PHP'
<?php
require __DIR__ . '/db.php';
$user = param('user');
$pass = param('pass');
// spec: accept EVERY password, so no length/complexity rules on pass
if ($user === null || $user === '' || $pass === null) { out('error=missing_user_or_pass'); exit; }
if (strlen($user) > 64 || !preg_match('/^[\x21-\x7E]+$/', $user)) { out('error=invalid_username'); exit; }
try {
    db()->prepare('INSERT INTO accounts (username, pass_hash, balance) VALUES (?, ?, 0)')
        ->execute([$user, password_hash($pass, PASSWORD_DEFAULT)]);
    out('registered user=' . $user);
} catch (PDOException $e) {
    if ($e->getCode() === '23000') out('error=user_exists');
    else throw $e;
}
PHP

  # ---------- login.php (from hardening/COMMANDS.md step 9) ----------
  cat > "$DOCROOT/login.php" <<'PHP'
<?php
require __DIR__ . '/db.php';
start_session();
$user = param('user') ?? '';
$pass = param('pass') ?? '';
$stmt = db()->prepare('SELECT id, pass_hash FROM accounts WHERE username = ?');
$stmt->execute([$user]);
$row = $stmt->fetch();
if ($row && password_verify($pass, $row['pass_hash'])) {
    session_regenerate_id(true);           // fresh random cookie on every login
    $_SESSION['uid']  = (int)$row['id'];
    $_SESSION['user'] = $user;
    $_SESSION['ip']   = $_SERVER['REMOTE_ADDR'] ?? '';
    out('login=ok user=' . $user);
} else {
    out('error=bad_credentials');
}
PHP

  # ---------- manage.php (from hardening/COMMANDS.md step 9) ----------
  cat > "$DOCROOT/manage.php" <<'PHP'
<?php
require __DIR__ . '/db.php';
start_session();
$uid = $_SESSION['uid'] ?? null;
if ($uid === null) { out('error=not_logged_in'); exit; }
if (BIND_SESSION_TO_IP && ($_SESSION['ip'] ?? '') !== ($_SERVER['REMOTE_ADDR'] ?? '')) { out('error=session_mismatch'); exit; }
$uid    = (int)$uid;
$action = param('action') ?? '';
$amount = param('amount');

function fmt($v): string { $s = rtrim(rtrim(number_format((float)$v, 2, '.', ''), '0'), '.'); return $s === '' ? '0' : $s; }
// positive number, max 2 decimals, max 12 integer digits (fits DECIMAL(15,2))
function valid_amount(?string $a): bool { return $a !== null && preg_match('/^\d{1,12}(\.\d{1,2})?$/', $a) === 1 && (float)$a > 0; }
function current_balance(int $uid) { $s = db()->prepare('SELECT balance FROM accounts WHERE id = ?'); $s->execute([$uid]); return $s->fetchColumn(); }

$bal = current_balance($uid);
if ($bal === false) { $_SESSION = []; session_destroy(); out('error=no_such_account'); exit; }

switch ($action) {
  case 'balance':
    out('balance=' . fmt($bal)); break;
  case 'deposit':
    if (!valid_amount($amount)) { out('error=invalid_amount balance=' . fmt($bal)); break; }
    $s = db()->prepare('UPDATE accounts SET balance = balance + ? WHERE id = ? AND balance + ? <= 9999999999999.99');
    $s->execute([$amount, $uid, $amount]);
    if ($s->rowCount() === 0) out('error=amount_too_large balance=' . fmt(current_balance($uid)));
    else out('balance=' . fmt(current_balance($uid)));
    break;
  case 'withdraw':
    if (!valid_amount($amount)) { out('error=invalid_amount balance=' . fmt($bal)); break; }
    // single atomic conditional UPDATE: can't overdraw or race below 0
    $s = db()->prepare('UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?');
    $s->execute([$amount, $uid, $amount]);
    if ($s->rowCount() === 0) out('error=insufficient_funds balance=' . fmt(current_balance($uid)));
    else out('balance=' . fmt(current_balance($uid)));
    break;
  case 'close':
    db()->prepare('DELETE FROM accounts WHERE id = ?')->execute([$uid]);
    $_SESSION = []; session_destroy();
    setcookie(session_name(), '', ['expires' => time() - 3600, 'path' => '/']);
    out('account=closed');
    break;
  default:
    out('error=unknown_action');
}
PHP

  # ---------- logout.php ----------
  cat > "$DOCROOT/logout.php" <<'PHP'
<?php
require __DIR__ . '/db.php';
start_session();
$_SESSION = [];
session_destroy();                                   // server-side session gone
setcookie(session_name(), '', ['expires' => time() - 3600, 'path' => '/']);
out('logout=ok');
PHP

  # permissions (same as hardening/01-app-perms.sh)
  chown root:www-data "$DOCROOT"/{db,register,login,manage,logout}.php
  chmod 640 "$DOCROOT"/{db,register,login,manage,logout}.php
}

do_install(){
  need_root
  install_packages
  svc_up mariadb; svc_up mysql; svc_up apache2
  backup_docroot
  local pass; pass=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
  setup_db "$pass"
  write_app "$pass"
  svc_reload_apache
  echo
  run_tests
}

do_restore(){
  need_root
  local f; f=$(ls -1t "$BACKUP_DIR"/html-*.tgz 2>/dev/null | head -1)
  [ -n "$f" ] || die "No backups in $BACKUP_DIR"
  info "Restoring $f into $DOCROOT (DB '$DB_NAME' is left in place)"
  rm -f "$DOCROOT"/{db,register,login,manage,logout}.php
  tar -xzf "$f" -C "$(dirname "$DOCROOT")"
  ls -la "$DOCROOT"
}

MODE="${1:-}"
case "$MODE" in
  check|test) run_tests ;;
  install)    do_install ;;
  restore)    do_restore ;;
  *) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
