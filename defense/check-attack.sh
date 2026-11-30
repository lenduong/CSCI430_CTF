#!/usr/bin/env bash
# =============================================================================
# check-attack.sh - CTF2 Team 6: "am I being attacked right now?"
#
# READ-ONLY. Changes nothing. Run it on blueserver AND on bluerouter:
#     sudo bash check-attack.sh            # full report
#     sudo bash check-attack.sh | tee ~/check-$(date +%H%M).txt
#
# It works out which node it is on (4.4.4.4 = blueserver, 4.4.4.1 = bluerouter)
# and prints sections. Lines starting with [!] are things to look at; the
# summary at the end lists them all again.
# =============================================================================
set -u
export PATH="$PATH:/usr/sbin:/sbin"

LOG=${ACCESS_LOG:-/var/log/apache2/access.log}
DOCROOT=${DOCROOT:-/var/www/html}
APP_FILES="db.php register.php login.php manage.php logout.php index.html"
LEGIT_UA=${LEGIT_UA:-curl/7.74.0}
FLAGFILE=$(mktemp); trap 'rm -f "$FLAGFILE"' EXIT

hdr(){ printf '\n\033[1;36m===== %s =====\033[0m\n' "$*"; }
ok(){ printf '  \033[32m[ok]\033[0m %s\n' "$*"; }
# flags go to a file because many checks run inside pipelines (subshells)
flag(){ printf '  \033[31m[!]\033[0m %s\n' "$*"; echo "$*" >> "$FLAGFILE"; }
note(){ printf '  [i] %s\n' "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo so logs and sockets are readable: sudo bash $0"; exit 1; }

ifaddr(){ ip -o -4 addr show 2>/dev/null | awk -v p="$1" 'index($4, p) == 1 {print $2; exit}'; }
ROLE=${ROLE:-}
if [ -z "$ROLE" ]; then
  if   ip -o -4 addr show | grep -q ' 4\.4\.4\.4/'; then ROLE=blueserver
  elif ip -o -4 addr show | grep -q ' 4\.4\.4\.1/'; then ROLE=bluerouter
  else ROLE=unknown; fi
fi
echo "check-attack.sh on $(hostname) as ROLE=$ROLE at $(date -u '+%F %T') UTC"
ip -o -4 addr show | awk '{print "  " $2 "  " $4}'

# -----------------------------------------------------------------------------
common_checks(){
  hdr "LOAD / MEMORY"
  uptime
  free -m 2>/dev/null | sed -n '1,2p'
  local l1; l1=$(awk '{print int($1)}' /proc/loadavg); local nc; nc=$(nproc)
  [ "$l1" -gt "$((nc*2))" ] && flag "Load $l1 is high for $nc CPU(s) (CPU-exhaustion attack or runaway process?)" || ok "load fine"

  hdr "WHO IS LOGGED IN / RECENT SSH LOGINS"
  who 2>/dev/null
  if have journalctl; then
    journalctl -u ssh -u sshd --since "-3h" --no-pager 2>/dev/null \
      | grep -E 'Accepted|Failed|Invalid user' | tail -15
    local odd
    odd=$(journalctl -u ssh -u sshd --since "-6h" --no-pager 2>/dev/null | grep Accepted \
          | grep -oE 'from [0-9.]+' | awk '{print $2}' | grep -v '^172\.30\.0\.1$' | sort | uniq -c)
    [ -n "$odd" ] && flag "SSH logins from somewhere other than the XDC (172.30.0.1): $(echo $odd)" || ok "SSH logins only from the XDC gateway"
    local fails; fails=$(journalctl -u ssh -u sshd --since "-1h" --no-pager 2>/dev/null | grep -cE 'Failed|Invalid user')
    [ "${fails:-0}" -gt 20 ] && flag "$fails failed SSH logins in the last hour (password guessing)"
  fi

  hdr "ACCOUNTS / SUDO / SSH KEYS (backdoor persistence)"
  awk -F: '$3==0{print "  uid0: "$1}' /etc/passwd
  [ "$(awk -F: '$3==0' /etc/passwd | wc -l)" -gt 1 ] && flag "More than one uid-0 account (fake root)"
  find /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d -newermt "-24 hours" 2>/dev/null \
    | while read -r f; do flag "Changed in last 24h: $f"; done
  for f in /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    if grep -qs NOPASSWD "$f"; then note "NOPASSWD sudo in $f: $(grep -h NOPASSWD "$f" | head -2 | tr '\n' ' ')"; fi
  done
  grep -E '^\s*[^#].*NOPASSWD' /etc/sudoers 2>/dev/null | sed 's/^/  sudoers: /'
  note "Compare the NOPASSWD lines above with CTF1: 'test ALL=(ALL) NOPASSWD: ALL' was the backdoor. SPHERE's own sudo rule for your class account is normal."
  find / -xdev -name authorized_keys -newermt "-48 hours" 2>/dev/null | while read -r f; do flag "authorized_keys changed in last 48h: $f"; done
  if [ -f /root/.ssh/authorized_keys ]; then note "root has $(grep -c . /root/.ssh/authorized_keys) authorized key(s)"; fi

  hdr "LISTENING PORTS (anything new = possible backdoor)"
  ss -tulpn 2>/dev/null | sed 's/  */ /g'
  ss -H -tlpn 2>/dev/null | awk '{print $4, $6}' | while read -r addr proc; do
    port=${addr##*:}
    case "$port" in
      22|80|443|53|5355) ;;
      3306) echo "$addr" | grep -qE '^(127\.0\.0\.1|\[::1\]):' || flag "MySQL listens on the network: $addr" ;;
      *) flag "Unexpected TCP listener $addr $proc" ;;
    esac
  done
  ss -H -ulpn 2>/dev/null | awk '{print $4, $6}' | while read -r addr proc; do
    port=${addr##*:}
    case "$port" in 53|68|123|5353|5355|323) ;; *) flag "Unexpected UDP listener $addr $proc" ;; esac
  done

  hdr "SUSPICIOUS PROCESSES (shells, listeners, things running from /tmp)"
  local susp
  susp=$(ps -eo pid,user,etime,cmd --no-headers 2>/dev/null \
    | grep -E 'nc -|ncat|netcat|socat|bash -i|sh -i|/dev/tcp/|python[0-9.]* -c|perl -e|php -r|ruby -e|/tmp/|/dev/shm/|/var/tmp/|msfconsole|meterpreter|xmrig|minerd' \
    | grep -vE 'grep -E|check-attack' )
  [ -n "$susp" ] && { flag "$(echo "$susp" | wc -l) suspicious process(es), first: $(echo "$susp" | head -1 | cut -c1-120)"; echo "$susp" | sed 's/^/      /'; } || ok "no obvious shell/listener processes"
  ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E '\(deleted\)|/tmp/|/dev/shm/' | sed 's/^/      /' | head -5 \
    | while read -r l; do flag "Process running a deleted or /tmp binary: $l"; done
  note "Top CPU:"; ps -eo pid,user,%cpu,%mem,etime,cmd --sort=-%cpu --no-headers | head -6 | sed 's/^/      /'
  local wwwproc; wwwproc=$(ps -u www-data -o pid,cmd --no-headers 2>/dev/null | grep -v apache2)
  [ -n "$wwwproc" ] && flag "www-data is running something other than apache2 (webshell?): $(echo "$wwwproc" | head -3 | tr '\n' ';')"

  hdr "OUTBOUND CONNECTIONS (reverse shells call out)"
  ss -H -tnp state established 2>/dev/null | awk '{print $3, $4, $5}' | while read -r l r p; do
    case "$l" in *:22|*:80|*:443) continue ;; esac
    case "$r" in 127.0.0.1:*|\[::1\]:*) continue ;; esac
    flag "Outbound connection $l -> $r $p"
  done

  hdr "CRON / TIMERS / SERVICES (persistence)"
  for u in $(cut -d: -f1 /etc/passwd); do
    c=$(crontab -u "$u" -l 2>/dev/null | grep -vE '^\s*(#|$)')
    [ -n "$c" ] && { flag "crontab for $u:"; echo "$c" | sed 's/^/      /'; }
  done
  find /etc/cron* /var/spool/cron /etc/systemd/system /lib/systemd/system /etc/rc.local /etc/profile.d /etc/ld.so.preload \
       -newermt "-48 hours" -type f 2>/dev/null | grep -v ctf6 | while read -r f; do flag "Persistence file changed in last 48h: $f"; done
  [ -s /etc/ld.so.preload ] && flag "/etc/ld.so.preload is not empty (rootkit trick): $(cat /etc/ld.so.preload)"

  hdr "RECENTLY CHANGED FILES (last 24h)"
  find /etc /usr/local /usr/bin /usr/sbin /root /home /tmp /var/tmp /dev/shm /var/www -xdev -type f -mmin -1440 2>/dev/null \
    | grep -vE '/\.bash_history$|/\.cache/|/\.viminfo$|ctf6|/bank-backups/|/sess_' | head -40 | sed 's/^/  /'
  find /tmp /var/tmp /dev/shm -type f \( -perm -u+x -o -name '*.sh' -o -name '*.php' -o -name '*.py' -o -name '*.elf' \) 2>/dev/null \
    | head -10 | while read -r f; do flag "Executable/script in a temp dir: $f"; done

  hdr "SUID FILES OUTSIDE THE USUAL PLACES"
  find / -xdev -perm -4000 -type f 2>/dev/null | grep -vE '^/usr/(bin|lib|libexec|sbin)/|^/bin/|^/sbin/' | while read -r f; do flag "Odd SUID binary: $f"; done
  for b in bash sh dash python3 perl find vim nano cp; do
    p=$(command -v "$b" 2>/dev/null) || continue
    [ -u "$(readlink -f "$p")" ] && flag "SUID bit on $p (instant root)"
  done

  hdr "FIREWALL (nft)"
  if have nft; then
    if nft list table inet ctf6 >/dev/null 2>&1; then
      ok "our ctf6 table is loaded. Drop counters:"
      nft list table inet ctf6 2>/dev/null | grep -E 'counter packets [1-9]' | sed 's/^\s*/      /' | head -20
    else note "no ctf6 table loaded (harden.sh not applied, or rolled back)"; fi
    others=$(nft list tables 2>/dev/null | grep -v 'inet ctf6')
    [ -n "$others" ] && note "other nft tables: $(echo $others)"
  fi
}

# -----------------------------------------------------------------------------
server_checks(){
  hdr "APACHE / DB SERVICES"
  for s in apache2 mariadb; do
    systemctl is-active --quiet "$s" 2>/dev/null && ok "$s running" || { systemctl list-unit-files 2>/dev/null | grep -q "^$s" && flag "$s is NOT running"; }
  done

  hdr "TCP STATE ON PORT 80 (flood / slowloris check)"
  ss -Hant 2>/dev/null | awk '$4 ~ /:80$/ {print $1}' | sort | uniq -c | sed 's/^/  /'
  local syn est
  syn=$(ss -Hant state syn-recv 2>/dev/null | wc -l)
  est=$(ss -Hant state established '( sport = :80 )' 2>/dev/null | wc -l)
  [ "$syn" -gt 50 ] && flag "$syn half-open SYN-RECV connections: SYN flood" || ok "SYN-RECV=$syn"
  [ "$est" -gt 100 ] && flag "$est open HTTP connections: slowloris / connection flood" || ok "ESTABLISHED on :80 = $est"
  note "Top sources holding connections to :80:"
  ss -Hant state established '( sport = :80 )' 2>/dev/null | awk '{print $4}' | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -5 | sed 's/^/      /'

  hdr "WEB TRAFFIC (from $LOG)"
  if [ ! -s "$LOG" ]; then
    flag "Access log $LOG is empty or missing. If the grader is running, NO traffic is reaching the server (link down / router dropping)."
  else
    local recent; recent=$(mktemp); tail -n 20000 "$LOG" > "$recent"
    note "Last request: $(tail -1 "$LOG" | cut -c1-160)"
    note "Requests per minute, last 15 minutes (normal is roughly 75-140):"
    awk '{print substr($4,2,17)}' "$recent" | uniq -c | tail -15 | sed 's/^/      /'
    local lastmin; lastmin=$(awk '{print substr($4,2,17)}' "$recent" | uniq -c | tail -2 | head -1 | awk '{print $1}')
    [ "${lastmin:-0}" -lt 30 ] && flag "Only ${lastmin:-0} requests in the last full minute: legit traffic is not getting through"
    [ "${lastmin:-0}" -gt 600 ] && flag "${lastmin} requests in the last minute: application-level flood"

    note "Status codes (last 20k requests):"
    awk '{print $9}' "$recent" | sort | uniq -c | sort -rn | head -8 | sed 's/^/      /'
    local s5; s5=$(awk '$9 ~ /^5/' "$recent" | wc -l)
    [ "$s5" -gt 20 ] && flag "$s5 server errors (5xx): app or DB breaking under load or attack. See /var/log/apache2/error.log"

    note "Top 10 source IPs:"
    awk '{print $1}' "$recent" | sort | uniq -c | sort -rn | head -10 | sed 's/^/      /'
    local nip; nip=$(awk '{print $1}' "$recent" | sort -u | wc -l)
    note "$nip distinct source IPs (the grader uses about 100 fixed 1.1.x.x IPs)"
    local red12; red12=$(awk '$1 ~ /^1\.2\./{print $1}' "$recent" | sort | uniq -c | sort -rn | head -5)
    [ -n "$red12" ] && flag "Requests from 1.2.x.x (attacker-only range): $(echo $red12)"

    note "User agents other than the grader's ($LEGIT_UA):"
    awk -F'"' -v ua="$LEGIT_UA" '$6 != ua {print $6}' "$recent" | sort | uniq -c | sort -rn | head -6 | sed 's/^/      /'
    local tools; tools=$(grep -ciE 'sqlmap|nikto|nmap|masscan|gobuster|dirbuster|dirb|wfuzz|ffuf|hydra|zgrab|nuclei|python-requests|go-http-client|ab/2|apachebench|siege|slowhttptest' "$recent")
    [ "$tools" -gt 0 ] && flag "$tools requests from attack tools (by user agent)"

    local sig; sig=$(grep -iE "union.*select|select.*from|%27|' *or|or%20|1=1|sleep\(|benchmark\(|information_schema|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|load_file|outfile|cmd=|/bin/(ba)?sh|wget%20|curl%20" "$recent")
    if [ -n "$sig" ]; then
      flag "$(echo "$sig" | wc -l) requests with injection/traversal patterns. Attacking IPs:"
      echo "$sig" | awk '{print $1}' | sort | uniq -c | sort -rn | head -8 | sed 's/^/      /'
      echo "$sig" | tail -3 | cut -c1-200 | sed 's/^/      e.g. /'
    else ok "no SQLi/traversal patterns in recent requests"; fi

    local paths; paths=$(awk '{print $7}' "$recent" | sed 's/?.*//' | grep -vE '^/(register|login|manage|logout)\.php$|^/$|^/index\.html$' | sort | uniq -c | sort -rn | head -8)
    [ -n "$paths" ] && { flag "Requests for paths that are not part of the app (scanning / backdoor probing):"; echo "$paths" | sed 's/^/      /'; }

    note "Who registers the most accounts (mass registration / username squatting):"
    grep 'register.php' "$recent" | awk '{print $1}' | sort | uniq -c | sort -rn | head -5 | sed 's/^/      /'
    note "Who hits login.php the most (password guessing):"
    grep 'login.php' "$recent" | awk '{print $1}' | sort | uniq -c | sort -rn | head -5 | sed 's/^/      /'
    rm -f "$recent"
  fi
  [ -f /var/log/apache2/error.log ] && { note "error.log tail:"; tail -5 /var/log/apache2/error.log | cut -c1-200 | sed 's/^/      /'; }
  [ -f /var/log/ctf6-alerts.log ] && { note "harden.sh alerts (last 10):"; tail -10 /var/log/ctf6-alerts.log | sed 's/^/      /'; }

  hdr "WEB ROOT INTEGRITY"
  ls -la "$DOCROOT" | sed 's/^/  /'
  find "$DOCROOT" -type f 2>/dev/null | while read -r f; do
    b=$(basename "$f")
    case " $APP_FILES " in *" $b "*) ;; *) flag "Unexpected file in web root: $f" ;; esac
  done
  for b in $APP_FILES; do [ -f "$DOCROOT/$b" ] || flag "App file missing: $DOCROOT/$b (deleted by attacker?)"; done
  grep -lE 'eval\(|base64_decode|shell_exec|passthru|system\(|proc_open|popen|assert\(|\$_(GET|POST|REQUEST|COOKIE)\[.*\]\s*\(' -r "$DOCROOT" 2>/dev/null \
    | while read -r f; do flag "Webshell-looking code in $f"; done
  find "$DOCROOT" -type f -newermt "-24 hours" 2>/dev/null | while read -r f; do note "changed in last 24h: $f"; done
  if [ -f /root/ctf6/pristine.sha256 ]; then
    (cd "$DOCROOT" && sha256sum -c --quiet /root/ctf6/pristine.sha256 2>&1) | grep -v '^$' | while read -r l; do flag "Differs from known-good copy: $l"; done
  fi
  find "$DOCROOT" -perm -o+w 2>/dev/null | while read -r f; do flag "World-writable in web root: $f"; done

  hdr "BANK APP QUICK TEST (throwaway account on 127.0.0.1)"
  if have curl; then
    local u="chk$RANDOM$RANDOM" j; j=$(mktemp)
    r1=$(curl -s -m 5 "http://127.0.0.1/register.php?user=$u&pass=pw1")
    r2=$(curl -s -m 5 -c "$j" "http://127.0.0.1/login.php?user=$u&pass=pw1")
    r3=$(curl -s -m 5 -b "$j" "http://127.0.0.1/manage.php?action=deposit&amount=5")
    curl -s -m 5 -b "$j" "http://127.0.0.1/manage.php?action=close" >/dev/null; rm -f "$j"
    echo "  register: $r1 | login: $r2 | deposit: $r3"
    echo "$r3" | grep -q 'balance=5' && ok "app works end to end" || flag "Bank app test failed (see above). Run: sudo bash ~/setup-bank.sh test"
  fi
  if have mysql; then
    n=$(mysql -N -e 'SELECT COUNT(*) FROM bank6.accounts' 2>/dev/null) && note "bank6.accounts rows: $n" || flag "Cannot read bank6.accounts (DB down or table dropped?)"
    neg=$(mysql -N -e 'SELECT COUNT(*) FROM bank6.accounts WHERE balance < 0' 2>/dev/null)
    [ "${neg:-0}" -gt 0 ] && flag "$neg account(s) with a NEGATIVE balance (app logic abused)"
  fi

  hdr "LINK TO BLUEROUTER"
  ping -c 3 -W 1 4.4.4.1 >/dev/null 2>&1 && ok "4.4.4.1 answers ping" || flag "Cannot ping bluerouter 4.4.4.1 (link down again?)"
  local srv_if; srv_if=$(ifaddr 4.4.4.4)
  [ -n "$srv_if" ] && ip -s link show "$srv_if" | sed 's/^/  /'
}

# -----------------------------------------------------------------------------
router_checks(){
  local cli srv red mg
  cli=$(ifaddr 1.1.); srv=$(ifaddr 4.4.4.1); red=$(ifaddr 1.2.); mg=$(ifaddr 172.30.)
  note "client side=$cli  server side=$srv  red side=${red:-<none: red shares the client side>}  mgmt=$mg"

  hdr "FORWARDING"
  [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] && ok "ip_forward=1" || flag "ip_forward is OFF: the router is not routing anything to blueserver!"

  hdr "TRAFFIC RATE PER INTERFACE (3 second sample)"
  declare -A rb rp tb
  for i in $cli $srv $red; do
    rb[$i]=$(cat /sys/class/net/$i/statistics/rx_bytes); rp[$i]=$(cat /sys/class/net/$i/statistics/rx_packets)
    tb[$i]=$(cat /sys/class/net/$i/statistics/tx_bytes)
  done
  sleep 3
  for i in $cli $srv $red; do
    rxm=$(( ( $(cat /sys/class/net/$i/statistics/rx_bytes) - ${rb[$i]} ) * 8 / 3 / 1000 ))
    txm=$(( ( $(cat /sys/class/net/$i/statistics/tx_bytes) - ${tb[$i]} ) * 8 / 3 / 1000 ))
    pps=$(( ( $(cat /sys/class/net/$i/statistics/rx_packets) - ${rp[$i]} ) / 3 ))
    printf '  %-10s in %7d kbit/s  out %7d kbit/s  in %6d pkt/s\n' "$i" "$rxm" "$txm" "$pps"
    if [ "$i" = "$srv" ] && [ "$txm" -gt 7000 ]; then flag "Sending $txm kbit/s to blueserver: the 10 Mbps link is (nearly) saturated. Network flood!"; fi
    [ "$pps" -gt 3000 ] && flag "$i is receiving $pps packets/s (flood)"
  done
  ip -s link show "$srv" 2>/dev/null | sed 's/^/  /'

  hdr "CONNTRACK"
  [ -r /proc/sys/net/netfilter/nf_conntrack_count ] && note "tracked flows: $(cat /proc/sys/net/netfilter/nf_conntrack_count) / max $(cat /proc/sys/net/netfilter/nf_conntrack_max)"

  hdr "PACKET SAMPLE (who is sending what toward blueserver)"
  if have tcpdump; then
    local cap; cap=$(mktemp)
    for i in $cli $red; do timeout 5 tcpdump -nn -e -i "$i" -c 3000 dst host 4.4.4.4 2>/dev/null >> "$cap"; done
    local tot; tot=$(wc -l < "$cap")
    note "$tot packets toward 4.4.4.4 in ~5s"
    note "Top sources:"
    awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$/ && $(i+1)==">"){split($i,a,"."); print a[1]"."a[2]"."a[3]"."a[4]; break}}' "$cap" \
      | sort | uniq -c | sort -rn | head -8 | sed 's/^/      /'
    note "By protocol / destination port:"
    awk '{for(i=1;i<=NF;i++) if($i ~ /^4\.4\.4\.4/){p=$i; sub(/:$/,"",p); n=split(p,a,"."); proto=($(i+1)=="Flags")?"tcp":tolower($(i+1)); sub(/,$/,"",proto); print proto, (n==5? "port " a[5] : ""); break}}' "$cap" \
      | sort | uniq -c | sort -rn | head -8 | sed 's/^/      /'
    note "Source MACs (the grader's traffic all arrives from ONE MAC; a second MAC sending 1.1.x.x packets = spoofing or red aliases):"
    awk '$2 ~ /^[0-9a-f][0-9a-f]:/{print $2}' "$cap" | sort | uniq -c | sort -rn | head -5 | sed 's/^/      /'
    local udp; udp=$(grep -c ' UDP\|udp' "$cap"); local icmp; icmp=$(grep -c 'ICMP' "$cap")
    [ "$udp" -gt 100 ] && flag "$udp UDP packets toward blueserver in 5s (UDP flood; the app only needs TCP 80)"
    [ "$icmp" -gt 100 ] && flag "$icmp ICMP packets toward blueserver in 5s (ping flood)"
    local syn; syn=$(grep -c 'Flags \[S\]' "$cap")
    [ "$syn" -gt 500 ] && flag "$syn SYNs toward blueserver in 5s (SYN flood)"
    local r12; r12=$(grep -cE ' 1\.2\.[0-9]+\.[0-9]+(\.[0-9]+)? > 4\.4\.4\.4' "$cap")
    [ "$r12" -gt 0 ] && flag "$r12 packets from 1.2.x.x (attacker-only range) arriving at the router (harden.sh drops these before the 10 Mbps link)"
    rm -f "$cap"
  else
    note "tcpdump not installed; skipped packet sample"
  fi

  hdr "NEIGHBORS"
  ip neigh show dev "$srv" 2>/dev/null | sed 's/^/  /'
  ip neigh show 4.4.4.4 2>/dev/null | grep -q PERMANENT && note "4.4.4.4 has a static (PERMANENT) ARP entry left from the Nov 23 debugging. If blueserver ever stops answering, remove it: sudo ip neigh del 4.4.4.4 dev $srv"
  ping -c 3 -W 1 4.4.4.4 >/dev/null 2>&1 && ok "blueserver 4.4.4.4 answers ping" || flag "Cannot ping blueserver 4.4.4.4 from the router"
}

common_checks
case "$ROLE" in
  blueserver) server_checks ;;
  bluerouter) router_checks ;;
  *) note "Not blueserver or bluerouter (no 4.4.4.4 / 4.4.4.1 address). Only the generic checks ran." ;;
esac

hdr "SUMMARY"
if [ ! -s "$FLAGFILE" ]; then ok "Nothing suspicious found."
else
  echo "  $(wc -l < "$FLAGFILE") thing(s) to look at:"
  sed 's/^/   - /' "$FLAGFILE"
fi
