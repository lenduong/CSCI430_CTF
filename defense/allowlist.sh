#!/usr/bin/env bash
# =============================================================================
# allowlist.sh - CTF2 Team 6: allow-list the grader's legit 1.1.x.x client IPs
#
# Step 1, on BLUESERVER: learn the legit IPs from the Apache logs
#   sudo bash allowlist.sh learn            # writes /root/ctf6/allowlist.txt + report
#
# Step 2, copy the list to bluerouter (from the XDC):
#   ssh blueserver 'sudo cat /root/ctf6/allowlist.txt' | ssh bluerouter 'sudo mkdir -p /root/ctf6 && sudo tee /root/ctf6/allowlist.txt >/dev/null'
#
# Step 3, on BLUEROUTER: enforce
#   sudo bash allowlist.sh apply            # SOFT mode (default, recommended)
#   sudo bash allowlist.sh apply strict     # STRICT: unknown 1.1.x.x dropped outright
#   sudo bash allowlist.sh status           # counters + IPs that completed a handshake but aren't listed
#   sudo bash allowlist.sh promote          # add those candidates to the list
#   sudo bash allowlist.sh add 1.1.2.3      # add one IP by hand    | del 1.1.2.3
#   sudo bash allowlist.sh off              # remove the allow-list (harden.sh rules stay)
#
# Modes for HTTP to 4.4.4.4 from a 1.1.x.x address NOT on the list:
#   soft   : allowed, but at most GRAY_RATE new connections per minute per IP
#            (default 10/min). The grader does ~1-2 requests/min per IP, so a new
#            legit IP the grader creates on the fly still gets through; an
#            attacker alias pretending to be a client is throttled to a trickle.
#   strict : dropped. Strongest, but a NEW legit IP loses every request until
#            you add it by hand, and "status"/"promote" can't spot new IPs in
#            strict mode (they never get to finish a handshake). Prefer soft.
#
# Safety: own table "inet ctf6allow" (separate from harden.sh's "inet ctf6"), only
# touches NEW TCP 80/443 connections forwarded to blueserver from 1.1.0.0/16.
# SSH and the management network are never touched. Not saved to disk: a reboot
# or "off" removes it.
# =============================================================================
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

MODE=${1:-help}
STATE=/root/ctf6
LIST=${LIST:-$STATE/allowlist.txt}
ALERTS=/var/log/ctf6-alerts.log
LEGIT_UA=${LEGIT_UA:-curl/7.74.0}
MIN_HITS=${MIN_HITS:-10}
GRAY_RATE=${GRAY_RATE:-}   # default: 2x the busiest legit IP's peak/min from learn, at least 10
APP_RE='^/(register|login|manage|logout)\.php(\?|$)'

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c 36 "[*] $*"; }; good(){ c 32 "[+] $*"; }; warn(){ c 33 "[!] $*"; }; die(){ c 31 "[x] $*"; exit 1; }
[ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash $0 $MODE"
mkdir -p "$STATE"; chmod 700 "$STATE"
ifaddr(){ ip -o -4 addr show 2>/dev/null | awk -v p="$1" 'index($4, p) == 1 {print $2; exit}'; }
valid_ip(){ [[ "$1" =~ ^1\.1\.([0-9]{1,3})\.([0-9]{1,3})$ ]] && [ "${BASH_REMATCH[1]}" -le 255 ] && [ "${BASH_REMATCH[2]}" -le 255 ]; }

# -----------------------------------------------------------------------------
# LEARN (blueserver)
# -----------------------------------------------------------------------------
do_learn(){
  local logs=() f tmp bad
  for f in /var/log/apache2/access.log /var/log/apache2/access.log.1 /var/log/apache2/access.log.*.gz; do [ -s "$f" ] && logs+=("$f"); done
  [ ${#logs[@]} -gt 0 ] || die "no Apache access logs found in /var/log/apache2"
  info "reading ${#logs[@]} log file(s): ${logs[*]}"
  tmp=$(mktemp -d)
  for f in "${logs[@]}"; do case "$f" in *.gz) zcat "$f" ;; *) cat "$f" ;; esac; done > "$tmp/all"

  # IPs that EVER did something a legit client never does -> never allow-list them
  APP_RE="$APP_RE" awk -F'"' -v ua="$LEGIT_UA" '
    BEGIN { re = ENVIRON["APP_RE"] }
    { split($1, a, " "); ip = a[1]; split($2, r, " "); path = r[2]
      if ($2 == "-") next   # 408: connection opened, request never arrived (timeout), not misbehaviour
      if ($6 != ua || path !~ re) print ip }' "$tmp/all" > "$tmp/bad"
  grep -iE "union.*select|select.*from|%27|'|or%20|1=1|sleep\(|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|cmd=" "$tmp/all" | awk '{print $1}' >> "$tmp/bad"
  [ -f "$ALERTS" ] && grep -oE '(AUTOBLOCK|MANUAL BLOCK) (\(log only\) )?[0-9.]+' "$ALERTS" | grep -oE '[0-9.]+$' >> "$tmp/bad"
  sort -u "$tmp/bad" -o "$tmp/bad"

  # candidates: 1.1.x.x, grader UA, app paths only, >= MIN_HITS requests, not bad
  APP_RE="$APP_RE" awk -F'"' -v ua="$LEGIT_UA" '
    BEGIN { re = ENVIRON["APP_RE"] }
    { split($1, a, " "); ip = a[1]; split($2, r, " "); path = r[2]
      if (ip ~ /^1\.1\.[0-9]+\.[0-9]+$/ && $6 == ua && path ~ re) {
        n[ip]++; m = substr(a[4], 2, 17); pm[ip SUBSEP m]++
        if (pm[ip SUBSEP m] > peak[ip]) peak[ip] = pm[ip SUBSEP m]
        d = substr(a[4], 2, 11); if (!((ip SUBSEP d) in seen)) { seen[ip SUBSEP d] = 1; days[ip]++ }
      } }
    END { for (ip in n) print ip, n[ip], days[ip], peak[ip] }' "$tmp/all" | sort -k2,2nr > "$tmp/cand"

  : > "$tmp/list"; local dropped=0 peak=0
  echo; printf '  %-16s %8s %5s %9s  %s\n' IP requests days peak/min verdict
  while read -r ip n d pk; do
    if grep -qxF "$ip" "$tmp/bad"; then v="EXCLUDED (did something non-legit)"; dropped=$((dropped+1))
    elif [ "$n" -lt "$MIN_HITS" ]; then v="excluded (fewer than $MIN_HITS requests)"; dropped=$((dropped+1))
    else v="allow"; echo "$ip" >> "$tmp/list"; [ "$pk" -gt "${peak:-0}" ] && peak=$pk; fi
    printf '  %-16s %8s %5s %9s  %s\n' "$ip" "$n" "$d" "$pk" "$v"
  done < "$tmp/cand"
  echo
  [ -f "$LIST" ] && cp "$LIST" "$LIST.prev"
  { echo "# learned $(date '+%F %T') on $(hostname); peak_per_min=$peak"; sort -t. -k3,3n -k4,4n "$tmp/list"; } > "$LIST"
  good "$(grep -vc '^#' "$LIST") IPs written to $LIST ($dropped excluded)"
  info "busiest listed IP made $peak requests in one minute. Soft mode on the router will let each unlisted IP make $(( peak*2 > 10 ? peak*2 : 10 )) new connections/min (2x the peak, minimum 10)."
  [ -f "$LIST.prev" ] && { local add; add=$(comm -13 <(grep -v '^#' "$LIST.prev" | sort) <(grep -v '^#' "$LIST" | sort) | wc -l); info "$add new since the last learn (old list kept as $LIST.prev)"; }
  echo
  echo "Next, from the XDC:"
  echo "  ssh blueserver 'sudo cat $LIST' | ssh bluerouter 'sudo mkdir -p $STATE && sudo tee $LIST >/dev/null'"
  echo "  ssh bluerouter 'sudo bash /CTF2_project/allowlist.sh apply'"
  rm -rf "$tmp"
}

# -----------------------------------------------------------------------------
# APPLY / STATUS / OFF (bluerouter)
# -----------------------------------------------------------------------------
router_ifs(){
  SRV_IF=$(ifaddr 4.4.4.1/); CLI_IF=$(ifaddr 1.1.)
  [ -n "$SRV_IF" ] || die "no 4.4.4.1 address here: run apply/status on bluerouter (learn runs on blueserver)"
}

do_apply(){
  local how=${1:-soft}; router_ifs
  [ -s "$LIST" ] || die "$LIST is missing or empty. Run 'learn' on blueserver and copy the file here (see top of this script)."
  local ips=() ip bad=0
  while read -r ip _; do
    [ -z "$ip" ] && continue; case "$ip" in \#*) continue ;; esac
    if valid_ip "$ip"; then ips+=("$ip"); else warn "skipping invalid / non-1.1.x.x entry: $ip"; bad=$((bad+1)); fi
  done < "$LIST"
  [ ${#ips[@]} -ge 20 ] || die "only ${#ips[@]} valid IPs in $LIST: too few to be the grader's list (expected ~90-100). Refusing."
  local elems; elems=$(IFS=,; echo "${ips[*]}")
  if [ -z "$GRAY_RATE" ]; then
    local pk; pk=$(grep -oE 'peak_per_min=[0-9]+' "$LIST" | cut -d= -f2); pk=${pk:-5}
    GRAY_RATE=$(( pk*2 > 10 ? pk*2 : 10 ))
  fi
  local action
  case "$how" in
    soft)   action="add @gray4 { ip saddr limit rate over ${GRAY_RATE}/minute burst ${GRAY_RATE} packets } counter drop comment \"unlisted 1.1.x.x: throttled\"" ;;
    strict) action="counter drop comment \"unlisted 1.1.x.x: dropped\"" ;;
    *) die "mode must be soft or strict" ;;
  esac
  local f=$STATE/ctf6allow.nft
  cat > "$f" <<EOF
table inet ctf6allow {}
delete table inet ctf6allow
table inet ctf6allow {
  set allow4 { type ipv4_addr; elements = { $elems } }
  # unlisted IPs that completed a TCP handshake (spoofers can't): promotion candidates
  set seen4 { type ipv4_addr; flags dynamic,timeout; timeout 2h; size 65535; }
  set gray4 { type ipv4_addr; flags dynamic,timeout; timeout 5m; size 65535; }
  chain forward_allow {
    type filter hook forward priority -20; policy accept;
    oifname "$SRV_IF" ip saddr 1.1.0.0/16 ip saddr @allow4 counter accept comment "listed grader IPs"
    oifname "$SRV_IF" ip saddr 1.1.0.0/16 ct state established add @seen4 { ip saddr } comment "learn: handshake completed"
    oifname "$SRV_IF" ip saddr 1.1.0.0/16 tcp dport { 80, 443 } ct state new $action
  }
}
EOF
  nft -c -f "$f" || die "nft rejected the ruleset ($f); nothing changed"
  local keep; keep=$(candidates | paste -sd, -)   # keep promotion candidates across re-applies
  nft -f "$f" || die "load failed"
  [ -n "$keep" ] && nft add element inet ctf6allow seen4 "{ $keep }" 2>/dev/null
  echo "$how" > "$STATE/allowlist.mode"
  echo "$(date '+%F %T') ALLOWLIST applied: ${#ips[@]} IPs, mode=$how" >> "$ALERTS"
  good "allow-list loaded: ${#ips[@]} IPs, mode=$how ($([ "$how" = soft ] && echo "unlisted 1.1.x.x limited to $GRAY_RATE new conns/min" || echo "unlisted 1.1.x.x dropped"))"
  info "harden.sh's rules (1.2/16 drop, rate limits) still apply on top. Check with: sudo bash $0 status"
}

do_status(){
  router_ifs
  if ! nft list table inet ctf6allow >/dev/null 2>&1; then warn "allow-list NOT loaded"; return; fi
  good "allow-list loaded, mode=$(cat "$STATE/allowlist.mode" 2>/dev/null || echo ?), $(nft list set inet ctf6allow allow4 | grep -oE '1\.1\.[0-9]+\.[0-9]+' | wc -l) IPs"
  nft list chain inet ctf6allow forward_allow | grep -E 'counter' | sed 's/^\s*/    /'
  local cands; cands=$(candidates)
  if [ -n "$cands" ]; then
    warn "unlisted IPs that completed a handshake in the last 2h (new grader IPs, or red aliases):"
    for ip in $cands; do
      h=$(grep -c "$ip" "$ALERTS" 2>/dev/null); echo "    $ip$([ "${h:-0}" -gt 0 ] && echo "   <- appears in alerts log, probably red")"
    done
    info "to allow them: sudo bash $0 promote   (or add IP one at a time)"
  else info "no unlisted IP has completed a handshake recently"; fi
  [ -s "$STATE/allowlist.mode" ] && [ "$(cat "$STATE/allowlist.mode")" = soft ] && \
    info "throttled right now: $(nft list set inet ctf6allow gray4 2>/dev/null | grep -oE '1\.1\.[0-9]+\.[0-9]+' | tr '\n' ' ')"
}
candidates(){ nft list set inet ctf6allow seen4 2>/dev/null | grep -oE '1\.1\.[0-9]+\.[0-9]+' | sort -u; }

do_add(){ # ip...
  router_ifs; local ip
  for ip in "$@"; do
    valid_ip "$ip" || { warn "not a 1.1.x.x address: $ip"; continue; }
    grep -qxF "$ip" "$LIST" 2>/dev/null || echo "$ip" >> "$LIST"
    nft add element inet ctf6allow allow4 "{ $ip }" 2>/dev/null && nft delete element inet ctf6allow seen4 "{ $ip }" 2>/dev/null
    good "allowed $ip"; echo "$(date '+%F %T') ALLOWLIST add $ip" >> "$ALERTS"
  done
}
do_del(){
  router_ifs; local ip=$1
  sed -i "/^${ip//./\\.}\$/d" "$LIST"; nft delete element inet ctf6allow allow4 "{ $ip }" 2>/dev/null && good "removed $ip"
}

case "$MODE" in
  learn)   do_learn ;;
  apply)   do_apply "${2:-soft}" ;;
  status)  do_status ;;
  promote) router_ifs; c=$(candidates); [ -n "$c" ] && do_add $c || info "no candidates" ;;
  add)     shift; [ $# -gt 0 ] || die "usage: $0 add 1.1.x.x [...]"; do_add "$@" ;;
  del)     [ -n "${2:-}" ] || die "usage: $0 del 1.1.x.x"; do_del "$2" ;;
  off)     nft delete table inet ctf6allow 2>/dev/null && good "allow-list removed" || info "allow-list was not loaded"
           echo "$(date '+%F %T') ALLOWLIST off" >> "$ALERTS" ;;
  *)       sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
