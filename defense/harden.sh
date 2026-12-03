#!/usr/bin/env bash
# =============================================================================
# harden.sh - CTF2 Team 6 defenses for blueserver and bluerouter
#
#   sudo bash harden.sh plan        # DRY RUN (default): show everything, change nothing
#   sudo bash harden.sh apply       # apply; firewall auto-reverts in 120s unless confirmed
#   sudo bash harden.sh confirm     # keep the firewall (run from a NEW ssh session)
#   sudo bash harden.sh status      # counters, blocked IPs, watcher/autoblock state, alerts
#   sudo bash harden.sh rollback    # undo everything this script did
#   sudo bash harden.sh snapshot    # (blueserver) re-take the known-good copy of the app
#   sudo bash harden.sh block IP [minutes]   # manually block an IP (default 60 min)
#   sudo bash harden.sh unblock IP
#
# The same file runs on both nodes. It detects the role from the addresses:
#   4.4.4.4 -> blueserver     4.4.4.1 -> bluerouter      (override: ROLE=...)
#
# Safety rules it follows (course rules + what we learned in CTF1):
#   * nftables only, one table "inet ctf6", every base chain has policy ACCEPT.
#     Nothing is saved to /etc/nftables.conf, so a reboot clears it (not sticky).
#   * SSH (tcp 22) is always accepted first. The management interface (172.30.x)
#     is never filtered except traffic from redserver's own management address.
#   * apply starts a watchdog that deletes the firewall after GRACE seconds
#     (default 120) unless you run "confirm" from a fresh SSH session.
#   * Apache/PHP changes are tested with a real register/login/deposit and are
#     reverted automatically if the bank app stops working.
#   * Re-running is safe (idempotent): everything is rebuilt, not appended.
#
# Tunables (env vars):  GRACE=120  AUTOBLOCK=block|log|off  RATE_PER_MIN=400
#   HTTP_NEW_PER_SEC=10 (router) / 20 (server)   HTTP_CONN_PER_IP=30
#   BLOCK_RED_NET=1  WHITE_MAC=xx:xx:..  (router: only accept client traffic from
#   the grader's MAC)   MGMT_LOCKDOWN=0  WATCH=1
# =============================================================================
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

MODE=${1:-plan}
STATE=/root/ctf6
ALERTS=/var/log/ctf6-alerts.log
DOCROOT=${DOCROOT:-/var/www/html}
ACCESS_LOG=${ACCESS_LOG:-/var/log/apache2/access.log}
APP_FILES=${APP_FILES:-"db.php register.php login.php manage.php logout.php index.html"}
DB_NAME=${DB_NAME:-bank6}
GRACE=${GRACE:-120}
AUTOBLOCK=${AUTOBLOCK:-block}
RATE_PER_MIN=${RATE_PER_MIN:-400}   # grader IPs peak ~115 req/min
HTTP_CONN_PER_IP=${HTTP_CONN_PER_IP:-30}
BLOCK_RED_NET=${BLOCK_RED_NET:-1}
WHITE_MAC=${WHITE_MAC:-}
MGMT_LOCKDOWN=${MGMT_LOCKDOWN:-0}
WATCH=${WATCH:-1}
WD_PID=/run/ctf6-watchdog.pid
NFT_FILE=$STATE/ctf6.nft

DRY=1; [ "$MODE" = apply ] && DRY=0

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c 36 "[*] $*"; }
good(){ c 32 "[+] $*"; }
warn(){ c 33 "[!] $*"; }
die(){ c 31 "[x] $*"; exit 1; }
plan(){ c 35 "    would: $*"; }
alert(){ echo "$(date '+%F %T') $*" >> "$ALERTS"; }
# run a command, or just print it in plan mode
run(){ if [ "$DRY" = 1 ]; then plan "$*"; else "$@"; fi; }
# write stdin to a file (plan mode: show a diff instead)
put(){
  local dst=$1 tmp; tmp=$(mktemp)
  cat > "$tmp"
  if [ "$DRY" = 1 ]; then
    if [ -f "$dst" ] && cmp -s "$tmp" "$dst"; then plan "keep $dst (already up to date)"
    else plan "write $dst ($(wc -l < "$tmp") lines)"; [ -f "$dst" ] && diff -u "$dst" "$tmp" | head -30 | sed 's/^/        /'; fi
    rm -f "$tmp"
  else
    mkdir -p "$(dirname "$dst")"; install -m "${PUT_MODE:-644}" "$tmp" "$dst"; rm -f "$tmp"
  fi
}

[ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash $0 $MODE"
command -v nft >/dev/null || die "nft not found (looked in PATH, /usr/sbin, /sbin)"
SYSCTL=$(command -v sysctl || echo /sbin/sysctl)
mkdir -p "$STATE" && chmod 700 "$STATE"
touch "$ALERTS" && chmod 600 "$ALERTS"

ifaddr(){ ip -o -4 addr show 2>/dev/null | awk -v p="$1" 'index($4, p) == 1 {print $2; exit}'; }
if [ -z "${ROLE:-}" ]; then
  if   [ -n "$(ifaddr 4.4.4.4/)" ]; then ROLE=blueserver
  elif [ -n "$(ifaddr 4.4.4.1/)" ]; then ROLE=bluerouter
  else ROLE=unknown; fi
fi
MGMT_IF=$(ifaddr 172.30.)
if [ "$ROLE" = blueserver ]; then SRV_IF=$(ifaddr 4.4.4.4/); else SRV_IF=$(ifaddr 4.4.4.1/); fi
CLI_IF=$(ifaddr 1.1.)
RED_IF=$(ifaddr 1.2.)
[ "$RED_IF" = "$CLI_IF" ] && RED_IF=""
HTTP_NEW_PER_SEC=${HTTP_NEW_PER_SEC:-$([ "$ROLE" = bluerouter ] && echo 10 || echo 20)}

# redserver's management (172.30.x) address: same experiment = same mgmt LAN,
# so red could skip bluerouter and hit us there directly.
RED_MGMT=$(getent ahostsv4 redserver 2>/dev/null | awk '$1 ~ /^172\.30\./{print $1; exit}')
PROTECT_RE='^(127\.|4\.4\.4\.|172\.30\.)'

# =============================================================================
# 1. KERNEL / SYSCTL (runtime only; saved originals are restored on rollback)
# =============================================================================
SYSCTL_SAVE=$STATE/sysctl.orig
set_sysctls(){
  local -a kv
  if [ "$ROLE" = blueserver ]; then
    kv=( net.ipv4.tcp_syncookies=1 net.ipv4.tcp_max_syn_backlog=4096 net.ipv4.tcp_synack_retries=2
         net.core.somaxconn=1024 net.ipv4.tcp_fin_timeout=15
         net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.all.send_redirects=0
         net.ipv4.conf.all.accept_source_route=0 net.ipv4.icmp_echo_ignore_broadcasts=1
         net.ipv4.icmp_ignore_bogus_error_responses=1 net.ipv4.conf.all.log_martians=1 )
  else
    kv=( net.ipv4.ip_forward=1 net.ipv4.tcp_syncookies=1
         net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.all.send_redirects=0
         net.ipv4.conf.all.accept_source_route=0 net.ipv4.icmp_echo_ignore_broadcasts=1 )
    # strict reverse-path filter on the experiment interfaces = kernel anti-spoofing
    for i in $CLI_IF $RED_IF; do kv+=( "net.ipv4.conf.$i.rp_filter=1" ); done
  fi
  info "sysctl ($ROLE)"
  for p in "${kv[@]}"; do
    k=${p%%=*}; v=${p#*=}; cur=$($SYSCTL -n "$k" 2>/dev/null) || { warn "  $k not available, skipped"; continue; }
    [ "$DRY" = 0 ] && ! grep -q "^$k=" "$SYSCTL_SAVE" 2>/dev/null && echo "$k=$cur" >> "$SYSCTL_SAVE"
    if [ "$cur" = "$v" ]; then echo "    $k = $v (already)"; else run "$SYSCTL" -q -w "$k=$v"; [ "$DRY" = 0 ] && echo "    $k: $cur -> $v"; fi
  done
}

# =============================================================================
# 2. FIREWALL RULESETS
# =============================================================================
router_ruleset(){
  local ext="\"$CLI_IF\""; [ -n "$RED_IF" ] && ext="\"$CLI_IF\", \"$RED_IF\""
  cat <<EOF
table inet ctf6 {}
delete table inet ctf6
table inet ctf6 {
  # IPs blocked by hand or by blueserver's autoblock (harden.sh block IP)
  set blocked4 { type ipv4_addr; flags timeout; }
  # per-source meter for new HTTP connections
  set http_new4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }

  # raw prerouting: throw away obvious junk BEFORE conntrack and before it can
  # eat the 10 Mbps link to blueserver
  chain prerouting_f {
    type filter hook prerouting priority -300; policy accept;
    iifname { $ext } ip daddr 4.4.4.4 ip saddr @blocked4 counter drop comment "blocked IPs"
$( [ "$BLOCK_RED_NET" = 1 ] && echo "    iifname { $ext } ip daddr 4.4.4.4 ip saddr 1.2.0.0/16 counter drop comment \"1.2/16 is attacker-only\"" )
$( [ -n "$RED_IF" ] && echo "    iifname \"$RED_IF\" ip daddr 4.4.4.0/24 counter drop comment \"nothing from the red side may reach blueserver\"" )
$( [ -n "$RED_IF" ] && echo "    iifname \"$RED_IF\" ip saddr 1.1.0.0/16 counter drop comment \"spoofed legit IPs arriving from red side\"" )
$( [ -n "$WHITE_MAC" ] && echo "    iifname \"$CLI_IF\" ip daddr 4.4.4.4 ether saddr != $WHITE_MAC counter drop comment \"only the grader's MAC\"" )
$( [ -n "$RED_MGMT" ] && [ -n "$MGMT_IF" ] && echo "    iifname \"$MGMT_IF\" ip saddr $RED_MGMT tcp dport != 22 counter drop comment \"redserver via management LAN\"" )
  }

  chain forward_f {
    type filter hook forward priority -10; policy accept;
    ct state invalid counter drop comment "out-of-state packets (ACK/RST floods)"

    # ---- traffic FROM blueserver ----
    iifname "$SRV_IF" ct state established,related accept
    iifname "$SRV_IF" ip daddr 1.0.0.0/8 ct state new counter drop comment "blueserver never dials clients: kills reverse shells"
    iifname "$SRV_IF" accept

    # ---- traffic TO blueserver ----
    oifname "$SRV_IF" ct state established,related accept
    oifname "$SRV_IF" icmp type echo-request limit rate 10/second accept
    oifname "$SRV_IF" meta l4proto icmp counter drop comment "ICMP flood"
    oifname "$SRV_IF" tcp dport { 80, 443 } tcp flags & (fin|syn|rst|ack) != syn counter drop comment "new conn without SYN"
    oifname "$SRV_IF" tcp dport { 80, 443 } add @http_new4 { ip saddr limit rate over ${HTTP_NEW_PER_SEC}/second burst $((HTTP_NEW_PER_SEC*3)) packets } counter drop comment "per-IP new-connection limit"
    oifname "$SRV_IF" tcp dport { 80, 443 } limit rate over 2000/second burst 2000 packets counter drop comment "global new-connection cap (protects the 10 Mbps link)"
    oifname "$SRV_IF" tcp dport { 80, 443 } accept
    oifname "$SRV_IF" counter drop comment "everything else to blueserver: UDP floods, port scans, backdoor ports"
  }

  # the router itself
  chain input_f {
    type filter hook input priority -10; policy accept;
    iif lo accept
    tcp dport 22 accept
    ct state established,related accept
    meta l4proto icmp limit rate 10/second accept
    iifname { $ext, "$SRV_IF" } ct state new counter drop comment "no new connections to the router from the experiment side"
  }
}
EOF
}

server_ruleset(){
  local mgmt_rules=""
  if [ -n "$MGMT_IF" ]; then
    mgmt_rules="    iifname \"$MGMT_IF\" ip saddr 172.30.0.1 accept comment \"XDC / SPHERE gateway\"
    iifname \"$MGMT_IF\" udp sport 67 udp dport 68 accept comment \"DHCP\""
    [ -n "$RED_MGMT" ] && mgmt_rules="    iifname \"$MGMT_IF\" ip saddr $RED_MGMT counter drop comment \"redserver via management LAN\"
$mgmt_rules"
  fi
  local final='iifname != "'"$MGMT_IF"'" ct state new counter drop comment "close every other port (backdoors)"'
  [ -z "$MGMT_IF" ] || [ "$MGMT_LOCKDOWN" = 1 ] && final='ct state new counter drop comment "close every other port (backdoors)"'
  [ -z "$MGMT_IF" ] && [ -z "$SRV_IF" ] && final='# no interface detected: not closing other ports'
  [ -z "$MGMT_IF" ] && [ -n "$SRV_IF" ] && final='iifname "'"$SRV_IF"'" ct state new counter drop comment "close every other port (backdoors)"'
  cat <<EOF
table inet ctf6 {}
delete table inet ctf6
table inet ctf6 {
  set blocked4 { type ipv4_addr; flags timeout; }
  set http_new4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }
  set http_conn4 { type ipv4_addr; flags dynamic; size 65535; }

  chain input_f {
    type filter hook input priority -10; policy accept;
    iif lo accept
    tcp dport 22 accept comment "never lock ourselves out"
    ip saddr @blocked4 counter drop comment "autoblock / manual blocks"
    ct state established,related accept
$mgmt_rules
    meta l4proto { icmp, ipv6-icmp } limit rate 20/second accept
    meta l4proto { icmp, ipv6-icmp } counter drop
    tcp dport { 80, 443 } add @http_new4 { ip saddr limit rate over ${HTTP_NEW_PER_SEC}/second burst $((HTTP_NEW_PER_SEC*2)) packets } counter drop comment "per-IP new-connection limit"
##CONNLIMIT##    tcp dport { 80, 443 } ct state new add @http_conn4 { ip saddr ct count over $HTTP_CONN_PER_IP } counter reject with tcp reset comment "per-IP open-connection cap (slowloris)"
    tcp dport { 80, 443 } accept
    $final
  }

  chain output_f {
    type filter hook output priority -10; policy accept;
    oif lo accept
    ct state established,related accept
    meta skuid "www-data" counter reject comment "web server never starts outbound connections: kills webshell reverse shells"
    ip daddr 1.0.0.0/8 ct state new counter reject comment "server never dials clients"
  }
}
EOF
}

build_ruleset(){
  if [ "$ROLE" = bluerouter ]; then router_ruleset > "$NFT_FILE"
  else
    server_ruleset | sed 's/^##CONNLIMIT##//' > "$NFT_FILE"
    # ct count in a set needs a newer kernel/nft; fall back without it if the check fails
    if ! nft -c -f "$NFT_FILE" >/dev/null 2>&1; then
      server_ruleset | grep -v '##CONNLIMIT##' > "$NFT_FILE"
      warn "this nft/kernel can't do per-IP connection counting; using the ruleset without it"
    fi
  fi
}

watchdog_start(){
  watchdog_stop quiet
  setsid nohup bash -c "sleep $GRACE || exit 0; nft delete table inet ctf6 2>/dev/null; \
     $SYSCTL -q -w net.netfilter.nf_conntrack_tcp_loose=1 2>/dev/null; \
     echo \"\$(date '+%F %T') WATCHDOG: firewall removed (not confirmed within ${GRACE}s)\" >> $ALERTS; \
     logger 'ctf6 watchdog removed firewall'; rm -f $WD_PID" >/dev/null 2>&1 &
  echo $! > "$WD_PID"
}
watchdog_stop(){
  if [ -f "$WD_PID" ]; then
    local p; p=$(cat "$WD_PID"); kill "$p" 2>/dev/null; pkill -P "$p" sleep 2>/dev/null; rm -f "$WD_PID"
    [ "${1:-}" = quiet ] || good "watchdog cancelled: firewall stays (until reboot or rollback)"
  else [ "${1:-}" = quiet ] || info "no watchdog running"; fi
}

apply_firewall(){
  info "firewall: table inet ctf6 on $ROLE (server-side=$SRV_IF client-side=${CLI_IF:-?} red-side=${RED_IF:-none} mgmt=${MGMT_IF:-?} redserver-mgmt=${RED_MGMT:-unknown})"
  [ -n "$SRV_IF" ] || { warn "could not find the 4.4.4.x interface; skipping firewall"; return; }
  [ "$ROLE" = bluerouter ] && [ -z "$CLI_IF" ] && { warn "could not find the 1.1.x client-side interface; skipping firewall"; return; }
  build_ruleset
  if ! nft -c -f "$NFT_FILE"; then warn "ruleset failed nft's syntax check; firewall NOT applied. File: $NFT_FILE"; return; fi
  if [ "$DRY" = 1 ]; then plan "load this ruleset (syntax check passed):"; grep -v '^\s*$' "$NFT_FILE" | sed 's/^/        /'; return; fi
  watchdog_start
  nft -f "$NFT_FILE" && FW_LOADED=1 && good "firewall loaded. Watchdog will REMOVE it in ${GRACE}s unless you confirm."
  if [ "$ROLE" = bluerouter ]; then
    # random mid-stream ACKs become "invalid" and get dropped (default 1 lets them through)
    sleep 2; $SYSCTL -q -w net.netfilter.nf_conntrack_tcp_loose=0 2>/dev/null && echo "    nf_conntrack_tcp_loose -> 0"
  fi
}

# =============================================================================
# 3. BLUESERVER: APP TEST, APACHE, PHP
# =============================================================================
app_ok(){
  local u="h6$RANDOM$RANDOM" j r; j=$(mktemp)
  curl -s -m 8 "http://127.0.0.1/register.php?user=$u&pass=pw" >/dev/null
  curl -s -m 8 -c "$j" "http://127.0.0.1/login.php?user=$u&pass=pw" >/dev/null
  r=$(curl -s -m 8 -b "$j" "http://127.0.0.1/manage.php?action=deposit&amount=7")
  curl -s -m 8 -b "$j" "http://127.0.0.1/manage.php?action=close" >/dev/null; rm -f "$j"
  echo "$r" | grep -q 'balance=7'
}
apache_reload(){ apache2ctl configtest >/dev/null 2>&1 && { systemctl reload apache2 2>/dev/null || service apache2 reload; }; }

APACHE_CONF=/etc/apache2/conf-available/zz-ctf6-hardening.conf
harden_apache(){
  info "apache: hide versions, block dir listing/odd methods/backup files, slowloris timeouts"
  [ -d /etc/apache2 ] || { warn "no /etc/apache2; skipped"; return; }
  [ "$DRY" = 0 ] && [ ! -f "$STATE/apache2-orig.tgz" ] && tar -czf "$STATE/apache2-orig.tgz" -C /etc apache2
  put "$APACHE_CONF" <<'EOF'
# CTF2 team 6 hardening (harden.sh). Remove with: a2disconf zz-ctf6-hardening
ServerTokens Prod
ServerSignature Off
TraceEnable Off
FileETag None
Timeout 20
KeepAlive On
KeepAliveTimeout 2
MaxKeepAliveRequests 100
LimitRequestBody 65536
LimitRequestFields 50
LimitRequestLine 4096
<IfModule reqtimeout_module>
    RequestReadTimeout header=5-15,MinRate=500 body=10,MinRate=500
</IfModule>
<Directory /var/www/html>
    Options -Indexes -Includes -ExecCGI
    AllowOverride None
    <LimitExcept GET POST HEAD>
        Require all denied
    </LimitExcept>
</Directory>
# dotfiles, backups, dumps, scripts, archives
<FilesMatch "(^\.|~$|\.(bak|old|orig|save|swp|inc|sql|tgz|tar|gz|zip|sh|log|ini|conf|phar|phtml|php[0-9])$)">
    Require all denied
</FilesMatch>
# db.php is only include()d, never requested
<Files "db.php">
    Require all denied
</Files>
EOF
  local m; for m in reqtimeout headers; do
    [ -f /etc/apache2/mods-enabled/$m.load ] || run a2enmod -q $m
  done
  for m in autoindex status cgi cgid userdir info; do
    [ -f /etc/apache2/mods-enabled/$m.load ] && { run a2dismod -q -f $m; [ "$DRY" = 0 ] && echo "$m" >> "$STATE/apache-disabled-mods"; }
  done
  [ -f /etc/apache2/conf-enabled/zz-ctf6-hardening.conf ] || run a2enconf -q zz-ctf6-hardening
  [ "$DRY" = 1 ] && return
  if ! apache2ctl configtest >/dev/null 2>&1; then
    apache2ctl configtest; warn "apache config broken: reverting our conf"; a2disconf -q zz-ctf6-hardening; apache_reload; return
  fi
  apache_reload; sleep 1
  if app_ok; then good "apache hardened, bank app still works"
  else warn "bank app FAILED after apache change: reverting"; a2disconf -q zz-ctf6-hardening; apache_reload; fi
}

harden_php(){
  info "php: disable shell functions + uploads, hide version, short time limits"
  local d dirs; dirs=$(ls -d /etc/php/*/apache2/conf.d 2>/dev/null)
  [ -n "$dirs" ] || { warn "no /etc/php/*/apache2/conf.d; skipped"; return; }
  for d in $dirs; do
    put "$d/99-ctf6-hardening.ini" <<'EOF'
; CTF2 team 6 hardening (harden.sh)
expose_php = Off
display_errors = Off
log_errors = On
allow_url_fopen = Off
allow_url_include = Off
file_uploads = Off
max_execution_time = 10
max_input_time = 10
memory_limit = 64M
post_max_size = 64K
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,curl_exec,curl_multi_exec,show_source,highlight_file,phpinfo,symlink,link,dl,putenv,mail,fsockopen,pfsockopen,stream_socket_client,stream_socket_server
open_basedir = /var/www/html:/var/lib/php/sessions:/tmp
session.cookie_httponly = 1
session.use_strict_mode = 1
session.use_only_cookies = 1
session.cookie_samesite = Lax
EOF
  done
  [ "$DRY" = 1 ] && return
  apache_reload; sleep 1
  if app_ok; then good "php hardened, bank app still works"
  else
    warn "bank app FAILED after php change: retrying without open_basedir"
    for d in $dirs; do sed -i 's/^open_basedir/;open_basedir/' "$d/99-ctf6-hardening.ini"; done
    apache_reload; sleep 1
    if app_ok; then good "php hardened (without open_basedir), app works"
    else warn "still failing: removing php hardening"; for d in $dirs; do rm -f "$d/99-ctf6-hardening.ini"; done; apache_reload; fi
  fi
}

# =============================================================================
# 4. BLUESERVER: WATCHER (self-heal) + AUTOBLOCK, run as transient systemd units
#    (gone after reboot, like the firewall)
# =============================================================================
WATCH_BIN=/usr/local/sbin/ctf6-watch
BLOCK_BIN=/usr/local/sbin/ctf6-autoblock

snapshot_app(){
  info "known-good copy of the app -> $STATE/pristine"
  local f missing=0
  for f in $APP_FILES; do [ -f "$DOCROOT/$f" ] || { warn "  $DOCROOT/$f missing"; missing=1; }; done
  if [ "$DRY" = 1 ]; then plan "copy $APP_FILES to $STATE/pristine (only if the app test passes)"; return; fi
  [ "$missing" = 1 ] && { warn "app files missing: not taking a snapshot. Fix the app (setup-bank.sh install) and run: sudo bash $0 snapshot"; return 1; }
  app_ok || { warn "bank app test fails right now: not snapshotting a broken app. Fix it, then: sudo bash $0 snapshot"; return 1; }
  grep -lE 'eval\(|base64_decode|shell_exec|passthru|system\(|proc_open|popen|assert\(' $(for f in $APP_FILES; do echo "$DOCROOT/$f"; done) 2>/dev/null \
    && { warn "an app file contains webshell-looking code (listed above). Not snapshotting."; return 1; }
  rm -rf "$STATE/pristine.new"; mkdir -p "$STATE/pristine.new"
  for f in $APP_FILES; do cp -p "$DOCROOT/$f" "$STATE/pristine.new/"; done
  rm -rf "$STATE/pristine"; mv "$STATE/pristine.new" "$STATE/pristine"
  (cd "$STATE/pristine" && sha256sum $APP_FILES > "$STATE/pristine.sha256")
  good "snapshot saved ($(echo $APP_FILES | wc -w) files)"
}

install_watcher(){
  info "watcher: every 20s restore app files, quarantine new files in web root, restart services, back up the DB, alert on backdoor changes"
  { cat <<EOF
#!/usr/bin/env bash
# ctf6-watch: self-healing loop for blueserver (installed by harden.sh)
export PATH="\$PATH:/usr/sbin:/sbin"
STATE=$STATE; DOCROOT=$DOCROOT; ALERTS=$ALERTS; DB=$DB_NAME
APP_FILES="$APP_FILES"
EOF
  cat <<'EOF'
alert(){ echo "$(date '+%F %T') $*" >> "$ALERTS"; logger -t ctf6-watch "$*"; }
fp(){ ( cat /etc/passwd /etc/shadow /etc/sudoers 2>/dev/null; ls -la /etc/sudoers.d /etc/cron.d /etc/systemd/system 2>/dev/null
        cat /etc/sudoers.d/* /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null
        find / -xdev -name authorized_keys -exec cat {} + 2>/dev/null; cat /etc/ld.so.preload 2>/dev/null ) | sha256sum | cut -c1-16; }
ports(){ ss -Hltnu 2>/dev/null | awk '{print $1, $5}' | sort -u; }
mkdir -p "$STATE/quarantine" "$STATE/db"
base_fp=$(fp); ports > "$STATE/ports.base"; n=0
alert "watcher started"
while true; do
  # 1. app files: restore anything missing or modified
  if [ -d "$STATE/pristine" ]; then
    for f in $APP_FILES; do
      if ! cmp -s "$STATE/pristine/$f" "$DOCROOT/$f"; then
        [ -f "$DOCROOT/$f" ] && cp -p "$DOCROOT/$f" "$STATE/quarantine/$(date +%H%M%S)-$f" 2>/dev/null
        cp -p "$STATE/pristine/$f" "$DOCROOT/$f"; chown root:www-data "$DOCROOT/$f"; chmod 640 "$DOCROOT/$f"
        alert "RESTORED $DOCROOT/$f (was missing or modified)"
      fi
    done
    # 2. anything else appearing in the web root = possible webshell -> quarantine
    find "$DOCROOT" -mindepth 1 -maxdepth 3 \( -type f -o -type l \) 2>/dev/null | while read -r p; do
      b=$(basename "$p"); [ "$(dirname "$p")" = "$DOCROOT" ] && case " $APP_FILES " in *" $b "*) continue ;; esac
      mv "$p" "$STATE/quarantine/$(date +%H%M%S)-$b" && alert "QUARANTINED unexpected file $p"
    done
    chown root:www-data "$DOCROOT"; chmod 750 "$DOCROOT"
  fi
  # 3. services
  for s in apache2 mariadb; do
    if systemctl list-unit-files "$s.service" >/dev/null 2>&1 && ! systemctl is-active --quiet "$s"; then
      systemctl start "$s" && alert "RESTARTED $s (it was down)"
    fi
  done
  # 4. database: dump every ~5 min; if the table vanished, restore the last dump
  if ! mysql -N -e "SELECT 1 FROM \`$DB\`.accounts LIMIT 1" >/dev/null 2>&1; then
    last=$(ls -1t "$STATE"/db/*.sql 2>/dev/null | head -1)
    if mysqladmin ping >/dev/null 2>&1 && [ -n "$last" ]; then
      mysql -e "CREATE DATABASE IF NOT EXISTS \`$DB\`" && mysql "$DB" < "$last" && alert "DB TABLE MISSING: restored $last"
    fi
  elif [ $((n % 15)) -eq 0 ]; then
    mysqldump --single-transaction "$DB" > "$STATE/db/$DB-$(date +%H%M).sql" 2>/dev/null
    ls -1t "$STATE"/db/*.sql 2>/dev/null | tail -n +25 | xargs -r rm -f
  fi
  # 5. backdoor tripwires (alert only, a human decides)
  cur=$(fp); [ "$cur" != "$base_fp" ] && { alert "ACCOUNTS/SUDO/CRON/SSH-KEYS CHANGED: run check-attack.sh"; base_fp=$cur; }
  ports > "$STATE/ports.now"
  new=$(comm -13 "$STATE/ports.base" "$STATE/ports.now"); [ -n "$new" ] && { alert "NEW LISTENING PORT: $(echo $new)"; cp "$STATE/ports.now" "$STATE/ports.base"; }
  n=$((n+1)); sleep 20
done
EOF
  } | PUT_MODE=755 put "$WATCH_BIN"
}

install_autoblock(){
  info "autoblock ($AUTOBLOCK): block IPs that send injection/scanner requests, >$RATE_PER_MIN req/min, or >30 404s/min (15 min, self-expiring)"
  info "  (safe because a logged HTTP request needs a full TCP handshake, so its source IP can't be spoofed)"
  { cat <<EOF
#!/usr/bin/env bash
# ctf6-autoblock: follow the Apache log and block attacking IPs (installed by harden.sh)
export PATH="\$PATH:/usr/sbin:/sbin"
LOG=$ACCESS_LOG; ALERTS=$ALERTS; MODE=$AUTOBLOCK; RATE=$RATE_PER_MIN; ALLOW=$STATE/allowlist.txt
EOF
  cat <<'EOF'
AWK=awk; awk -W version 2>&1 | grep -qi mawk && AWK="awk -W interactive"
tail -n0 -F "$LOG" 2>/dev/null | $AWK -v mode="$MODE" -v rate="$RATE" -v alerts="$ALERTS" -v allowf="$ALLOW" '
BEGIN { while ((getline l < allowf) > 0) if (l !~ /^#/) listed[l] = 1 }
function block(ip, why,   cmd) {
  if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return
  if (ip ~ /^(127\.|4\.4\.4\.|172\.30\.)/) return
  if ((ip in done) && done[ip] == min) return
  done[ip] = min
  print strftime_safe() " AUTOBLOCK " (mode=="block" ? "" : "(log only) ") ip " : " why >> alerts; fflush(alerts)
  if (mode == "block") {
    cmd = "nft add element inet ctf6 blocked4 { " ip " timeout 15m } 2>/dev/null"; system(cmd)
    cmd = "ss -K dst " ip " >/dev/null 2>&1"; system(cmd)
  }
}
function strftime_safe(   d) { return "[" substr($4, 2) "]" }
{
  ip = $1; m = substr($4, 2, 17)
  if (m != min) { min = m; delete cnt; delete c404 }
  split($0, q, "\""); req = tolower(q[2]); ua = tolower(q[6])
  if (req ~ /union.*select|select.*from|%27|'"'"'|or%20|1=1|sleep\(|benchmark\(|information_schema|\.\.\/|%2e%2e|\/etc\/passwd|<script|%3cscript|load_file|outfile|cmd=|\/bin\/(ba)?sh|wget|%60|\$\(/) { block(ip, "injection: " substr(q[2], 1, 120)); next }
  if (ua ~ /sqlmap|nikto|nmap|masscan|gobuster|dirbuster|dirb|wfuzz|ffuf|hydra|zgrab|nuclei|slowhttptest|apachebench|siege/) { block(ip, "attack tool UA: " ua); next }
  if (ip in listed) next   # known grader IP: only injection/tool hits above can block it
  if (++cnt[ip] > rate) { block(ip, "rate " cnt[ip] " req/min"); next }
  if ($9 == "404" && ++c404[ip] > 30) { block(ip, "scanning (" c404[ip] " 404s/min)") }
}'
EOF
  } | PUT_MODE=755 put "$BLOCK_BIN"
}

start_unit(){ # name, command   (transient: does not come back after a reboot)
  local u=$1; shift
  if [ "$DRY" = 1 ]; then plan "start transient unit $u: $*"; return; fi
  stop_unit "$u"
  if systemd-run --unit="$u" --description="ctf6 $u" -p Restart=always -p RestartSec=5 "$@" >/dev/null 2>&1; then
    good "started $u (systemctl status $u)"
  else  # no systemd: plain background loop
    setsid nohup bash -c 'while true; do "$@"; sleep 5; done' _ "$@" >/dev/null 2>&1 &
    echo $! > "/run/$u.pid"; good "started $u (background loop, pid $!)"
  fi
}
stop_unit(){
  systemctl stop "$1" 2>/dev/null; systemctl reset-failed "$1" 2>/dev/null
  if [ -f "/run/$1.pid" ]; then
    local p; p=$(cat "/run/$1.pid"); kill -- -"$p" 2>/dev/null || kill "$p" 2>/dev/null; rm -f "/run/$1.pid"
  fi
}
unit_running(){ systemctl is-active --quiet "$1" 2>/dev/null || { [ -f "/run/$1.pid" ] && kill -0 "$(cat "/run/$1.pid")" 2>/dev/null; }; }

# =============================================================================
# MODES
# =============================================================================
show_header(){
  c 1 "harden.sh  mode=$MODE  role=$ROLE  host=$(hostname)"
  echo "    server-side=$SRV_IF client-side=${CLI_IF:-none} red-side=${RED_IF:-none} mgmt=${MGMT_IF:-none} redserver-mgmt=${RED_MGMT:-unknown}"
  [ "$ROLE" = unknown ] && die "no 4.4.4.4 or 4.4.4.1 address here; set ROLE=blueserver or ROLE=bluerouter"
  [ "$MODE" = plan ] && c 35 "DRY RUN: nothing will change. Run 'sudo bash $0 apply' to apply."
}

do_apply(){
  show_header
  set_sysctls
  if [ "$ROLE" = blueserver ]; then
    if command -v curl >/dev/null && [ "$DRY" = 0 ] && ! app_ok; then
      warn "the bank app test FAILS before any change. Fix it first (sudo bash ~/setup-bank.sh test). Continuing with network-only steps."
      APP_BROKEN=1
    fi
    if [ -z "${APP_BROKEN:-}" ]; then harden_apache; harden_php; fi
    if [ "$WATCH" = 1 ]; then
      [ -d "$STATE/pristine" ] || snapshot_app
      install_watcher; start_unit ctf6-watch "$WATCH_BIN"
    fi
    if [ "$AUTOBLOCK" != off ]; then install_autoblock; start_unit ctf6-autoblock "$BLOCK_BIN"; fi
  fi
  apply_firewall
  if [ "$DRY" = 0 ] && [ -n "${FW_LOADED:-}" ]; then
    echo
    c 1 "NEXT (within ${GRACE}s): open a NEW terminal on the XDC, 'ssh $ROLE', and run:"
    c 1 "    sudo bash $(readlink -f "$0") confirm"
    c 1 "If the new SSH session hangs, do nothing: the firewall removes itself in ${GRACE}s."
    [ "$ROLE" = blueserver ] && echo "Then check the app from the XDC/router: curl -s 'http://4.4.4.4/login.php?user=x&pass=y'  (want error=bad_credentials)"
  fi
}

do_status(){
  show_header 2>/dev/null
  if nft list table inet ctf6 >/dev/null 2>&1; then
    good "firewall loaded. Rules that have matched:"
    nft list table inet ctf6 | grep -E 'counter packets [1-9]' | sed 's/^\s*/    /'
    echo "    blocked IPs: $(nft list set inet ctf6 blocked4 2>/dev/null | tr -d '\n' | grep -oE 'elements = \{[^}]*\}' || echo none)"
  else warn "firewall NOT loaded"; fi
  [ -f "$WD_PID" ] && warn "watchdog is still running: run 'confirm' or the firewall disappears" || info "no watchdog pending"
  for u in ctf6-watch ctf6-autoblock; do unit_running $u && good "$u running" || info "$u not running"; done
  [ -f "$ALERTS" ] && { info "last alerts:"; tail -15 "$ALERTS" | sed 's/^/    /'; }
}

do_rollback(){
  info "rolling back"
  watchdog_stop quiet
  nft delete table inet ctf6 2>/dev/null && good "firewall removed"
  for u in ctf6-watch ctf6-autoblock; do stop_unit $u; done
  if [ -f "$SYSCTL_SAVE" ]; then
    while IFS='=' read -r k v; do $SYSCTL -q -w "$k=$v" 2>/dev/null; done < "$SYSCTL_SAVE"; rm -f "$SYSCTL_SAVE"; good "sysctls restored"
  fi
  $SYSCTL -q -w net.netfilter.nf_conntrack_tcp_loose=1 2>/dev/null
  if [ "$ROLE" = blueserver ]; then
    [ -f /etc/apache2/conf-enabled/zz-ctf6-hardening.conf ] && a2disconf -q zz-ctf6-hardening
    rm -f "$APACHE_CONF" /etc/php/*/apache2/conf.d/99-ctf6-hardening.ini
    [ -f "$STATE/apache-disabled-mods" ] && { sort -u "$STATE/apache-disabled-mods" | xargs -r a2enmod -q; rm -f "$STATE/apache-disabled-mods"; }
    apache_reload && good "apache/php hardening removed"
  fi
  info "kept for you: $STATE (pristine app copy, quarantine, DB dumps) and $ALERTS"
}

case "$MODE" in
  plan|apply) do_apply ;;
  confirm)    watchdog_stop ;;
  status)     do_status ;;
  rollback)   do_rollback ;;
  snapshot)   DRY=0; snapshot_app ;;
  block)
    ip=${2:-}; mins=${3:-60}
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: $0 block 1.2.3.4 [minutes]"
    [[ "$ip" =~ $PROTECT_RE ]] && die "refusing to block a protected address ($ip)"
    nft add element inet ctf6 blocked4 "{ $ip timeout ${mins}m }" && good "blocked $ip for ${mins}m" && alert "MANUAL BLOCK $ip ${mins}m" ;;
  unblock)
    nft delete element inet ctf6 blocked4 "{ ${2:-} }" && good "unblocked ${2:-}" ;;
  *) sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
