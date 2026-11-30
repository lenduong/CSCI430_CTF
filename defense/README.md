# CTF2 Team 6 defense kit (blueserver + bluerouter)

Two scripts. Both detect which node they are on (4.4.4.4 = blueserver, 4.4.4.1 = bluerouter), so copy both files to both nodes.

| Script | Changes anything? | Use it for |
|---|---|---|
| `check-attack.sh` | No, read-only | "Am I being attacked right now?" Prints a report; `[!]` lines are findings, repeated in a summary at the end. |
| `harden.sh` | Only with `apply` | Firewall, kernel, Apache, PHP, self-healing watcher and IP autoblock. `plan` (the default) is a dry run. |

## Quick start

```bash
# from the team6blue XDC, once per node
scp check-attack.sh harden.sh blueserver:~
scp check-attack.sh harden.sh bluerouter:~

# on each node
sudo bash ~/check-attack.sh | tee ~/check-$(date +%H%M).txt   # 1. look first
sudo bash ~/harden.sh plan                                     # 2. dry run, read it
sudo bash ~/harden.sh apply                                    # 3. apply
#   -> within 120 s, open a NEW terminal: ssh <node>; sudo bash ~/harden.sh confirm
#   -> if that new SSH hangs, do nothing: the firewall deletes itself after 120 s
sudo bash ~/harden.sh status                                   # 4. counters, blocked IPs, alerts
sudo bash ~/setup-bank.sh test                                 # 5. (blueserver) app still passes
```

Do **bluerouter first**. It stops floods before they reach the 10 Mbps link, which is the link that died on Nov 23.

Panic button: `sudo bash ~/harden.sh rollback` undoes everything (firewall, sysctls, Apache/PHP config, background jobs).
The firewall is never saved to disk, so a reboot also clears it (course rule: no sticky rules). After a reboot, run `apply` again.

## What `harden.sh apply` does

### bluerouter (network attacks)
All rules are in one nftables table, `inet ctf6`. Every chain's default policy is accept.
1. **Drops all of 1.2.0.0/16 headed to blueserver**, before conntrack. The course says legit clients only use chosen 1.1.0.0/16 IPs, so 1.2/16 is attacker-only.
2. **Anti-spoofing.** If the router has a separate red-side interface (1.2.1.1), nothing from it may reach blueserver, which covers red's 1.1.x aliases and spoofed legit IPs. Strict `rp_filter` is also turned on for the client and red interfaces.
3. **Only TCP 80/443 and rate-limited ping reach blueserver.** UDP floods, port scans and backdoor ports are dropped at the router.
4. **SYN/ACK flood limits.** New connections must start with a SYN. There is a limit per source (10/s, burst 30) and a global cap (2000/s), and out-of-state packets are dropped (`nf_conntrack_tcp_loose=0`).
5. **Blueserver can't open new connections to 1.0.0.0/8**, which kills reverse shells. Its replies still pass.
6. **The router itself** accepts SSH, but no other new connections from the experiment side.
7. Optional: `WHITE_MAC=xx:xx:xx:xx:xx:xx` only accepts client-side traffic from the grader's MAC. `check-attack.sh` shows the MACs it sees.

### blueserver (application attacks + backdoors)
1. **Firewall.** SSH is always open and port 80 is open. Every other port is closed on the 4.4.4.4 side, which shuts any bind-shell backdoor. There is a per-IP new-connection limit and a cap of 30 open connections per IP (slowloris). Traffic from redserver's management IP (looked up from `/etc/hosts`) is dropped. `www-data` can't make outbound connections, which stops webshell reverse shells.
2. **Kernel:** SYN cookies, bigger SYN backlog, no ICMP redirects or source routing.
3. **Apache:** version hidden; no directory listing, TRACE, PUT or other odd methods; `db.php` and backup/dump files can't be fetched; short timeouts plus `mod_reqtimeout` against slowloris; a few unneeded modules turned off.
4. **PHP:** shell and network functions disabled, uploads off, `open_basedir` on, short time limits.
5. **After steps 3 and 4 the script runs a real register/login/deposit/close.** If the app breaks, it reverts that step on its own.
6. **Self-healing watcher** (`ctf6-watch`, every 20 s):
   - restores any app file that is deleted or changed, from a known-good copy in `/root/ctf6/pristine`
   - moves any new file in the web root (a webshell, for example) to `/root/ctf6/quarantine`
   - restarts Apache or MariaDB if either is down
   - dumps the `bank6` DB every ~5 min and restores the last dump if the table disappears
   - logs a warning if users, sudoers, cron, SSH keys or listening ports change
7. **Autoblock** (`ctf6-autoblock`) follows the access log and blocks an IP for 15 min (auto-expiring) when it:
   - sends SQLi, traversal or command-injection requests
   - uses a scanner user agent (sqlmap, nikto, nmap...)
   - sends more than 400 requests/min (the grader's busiest IP peaks near 115/min; IPs on the allow-list are never rate-blocked)
   - gets more than 30 404s in a minute

All alerts go to `/var/log/ctf6-alerts.log`.

### Why autoblock is on the server but not the router
Red can **spoof** legit IPs in raw packets, so blocking by "who is flooding" at the router could block a real grader IP. The router therefore uses rate limits, not bans.
A request that shows up in Apache's log needed a full TCP handshake. Red can't complete one with a spoofed address, because the replies go to whiteserver. That makes those IPs safe to block.

## Add-on: grader IP allow-list (`allowlist.sh`)
The professor's spec suggests it: "spot legitimate IPs... allow-list them and block everything else".
1. **blueserver:** `sudo bash allowlist.sh learn`. This reads the Apache logs, including rotated ones, and keeps 1.1.x.x IPs that:
   - send only the grader's `curl/7.74.0` user agent to the four app pages
   - have at least 10 requests
   - have never appeared in an attack pattern or in `/var/log/ctf6-alerts.log`

   The result goes to `/root/ctf6/allowlist.txt`.
2. **XDC:** copy the list to the router:
   `ssh blueserver 'sudo cat /root/ctf6/allowlist.txt' | ssh bluerouter 'sudo mkdir -p /root/ctf6 && sudo tee /root/ctf6/allowlist.txt >/dev/null'`
3. **bluerouter:** `sudo bash allowlist.sh apply` (soft mode).
   - Listed IPs pass.
   - An unlisted 1.1.x.x IP gets at most 2x the busiest legit IP's per-minute peak (minimum 10) new connections per minute. A new IP that the grader creates on the fly still gets served, while an attacker alias is held to a trickle.
   - `apply strict` drops unlisted IPs outright. A new legit IP then loses points until you add it by hand.
4. `status` shows unlisted IPs that completed a TCP handshake (spoofers can't) as promotion candidates. `promote` adds them, `add`/`del IP` edits the list by hand, and `off` removes the allow-list.

The allow-list is its own nft table (`inet ctf6allow`), so `harden.sh` re-applies and rollbacks don't touch it, and the other way round.

## Add-on: database backups (`dbbackup.sh`, blueserver)
`sudo bash dbbackup.sh install` adds `/etc/cron.d/ctf6-dbbackup`. It runs `mysqldump` of `bank6` every 10 min into `/root/ctf6/dbbackup/` and keeps 24 h.
- `list` shows the backups.
- `restore` restores the newest one, or `restore FILE` a specific one. It always saves a `-pre-restore` copy first, so the restore can be undone.
- `uninstall` removes the cron job.

This is separate from the watcher's 5-minute safety dumps, which only cover the last ~2 hours.

## Tunables (env vars before `apply`)
`GRACE=120` watchdog seconds · `AUTOBLOCK=block|log|off` · `RATE_PER_MIN=400` · `HTTP_NEW_PER_SEC` (router 10, server 20) · `HTTP_CONN_PER_IP=30` · `BLOCK_RED_NET=1` · `WHITE_MAC=` · `MGMT_LOCKDOWN=0` (1 = also close other ports on the 172.30 management side; XDC 172.30.0.1, SSH and DHCP stay open) · `WATCH=1`

## Other commands
```bash
sudo bash harden.sh block 1.2.3.4 60     # block for 60 min (works on either node)
sudo bash harden.sh unblock 1.2.3.4
sudo bash harden.sh snapshot             # blueserver: re-take known-good app copy after you change the app on purpose
sudo tail -f /var/log/ctf6-alerts.log    # live alerts
```
**If you edit the app on purpose, run `snapshot` afterwards.** Otherwise the watcher will "restore" your edit away.

## Tested
Tested in a sandbox with network namespaces wired like the CTF2 topology (whiteserver, redserver, bluerouter, blueserver, management LAN).
- Legit HTTP from 1.1.x passes.
- Red's 1.2.x traffic, and red's 1.1.x aliases from the red side, are dropped.
- Non-80 ports and server-initiated connections are blocked.
- The watchdog removes the firewall when it isn't confirmed, and `confirm` keeps it.
- Apache/PHP hardening still passes `setup-bank.sh test`.
- The watcher restored a deleted and a modified app file, quarantined a planted `shell.php`, and restored a dropped `accounts` table.
- Autoblock caught SQLi, an nmap user agent, a request flood and 404 scanning, and left a normal client alone.

Not tested on the real SPHERE nodes. Use `plan` first.
