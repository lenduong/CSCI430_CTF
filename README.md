# CSCI430 CTF2: Team 6 (blue side)

This README is a hand-off document. It should give a new teammate, or their
Claude, enough context to pick up the project without the original chat.

## Project context

- **Course project:** CSCI430 CTF2, a network attack/defense exercise on the SPHERE testbed. It continues CTF1.
- **Our role:** Team 6, blue side. We defend **blueserver** (Apache + PHP bank app with MariaDB) and **bluerouter**. Another team's red server attacks us.
- **Access:** through the team's XDC on SPHERE, then `ssh blueserver` / `ssh bluerouter`.
- **Scoring:** blue earns a point for each legitimate request served correctly. Our understanding is that "red" counts points we lost to failed attacks, and a legit request that fails simply doesn't score (no penalty). *(Our reading of the rules, not confirmed.)*

### Topology

```
 whiteserver (legit clients, fixed IPs in 1.1.0.0/16)
 redserver   (attackers; can alias and spoof 1.1/16 and 1.2/16)
        │
        ▼
 bluerouter
   enp2s4f0  1.1.1.2       (client side)
   enp2s3f0  4.4.4.1       (server side)
   enp2s2f0  172.30.0.11   (management)
        │
        │  10 Mbps link
        ▼
 blueserver
   enp2s3f0  4.4.4.4/8     (routes 1.1/16 and 1.2/16 via 4.4.4.1)
   enp2s2f0  172.30.0.12   (management)
```

### Ground rules and gotchas

- Never break SSH (port 22) or anything SPHERE needs, or the experiment has to be rebuilt.
- Never blanket-block source IPs. The legit clients share address space with the attackers. Defend by request content/behavior, or allow-list the known legit client IPs.
- Accept every password (spec requirement).
- The course says not to make firewall rules persistent, and that network attacks are best handled on **bluerouter**.
- Neither node has `iptables`, `ufw` or `sysctl` on `PATH`. Use `nft` and `/sbin/sysctl`.

## Repository layout

| Path | What it is |
|---|---|
| `setup/setup-bank.sh` | Deploys and tests our bank app on blueserver for Milestones 1 and 2 |
| `setup/README.md` | How to run `setup-bank.sh` and what each endpoint returns |
| `docs/incident-2026-11-23-link-outage.md` | Shorter, report-style version of the incident below |
| `defense/check-attack.sh` | Read-only "am I being attacked?" report for blueserver or bluerouter |
| `defense/harden.sh` | Defenses for both nodes (nft firewall, sysctl, Apache/PHP, self-heal watcher, autoblock) with dry run, 120 s auto-revert watchdog and rollback |
| `defense/allowlist.sh` | Learns the grader's IPs from the Apache log on blueserver, then applies a soft or strict allow-list on bluerouter (own nft table `inet ctf6allow`) |
| `defense/dbbackup.sh` | Backs up the bank database every 10 minutes by cron to `/root/ctf6/dbbackup` |
| `defense/README.md` | How to run the defense kit and what each rule does |
| `report/CTF2_Team6_Report.pdf` | Our written CTF2 report (blue team) |

## Code so far: bank app setup (`setup/setup-bank.sh`)

One script with four modes, run as root on blueserver. It has been run there with `install`.

| Mode | What it does |
|---|---|
| `check` | Tests the app that is already there. Changes nothing. |
| `install` | Backs up `/var/www/html` to `/root/bank-backups/`, deploys our app, then runs the tests. |
| `test` | Re-runs the Milestone 1 and 2 tests at any time. |
| `restore` | Puts the latest backup of `/var/www/html` back. |

What the deployed app does:

- **Milestone 1:** `register.php`, `login.php` (sets a `BANKSESSID` cookie).
- **Milestone 2:** `manage.php` deposit, withdraw (refused when funds are short), balance and close; `logout.php` invalidates the session on the server.
- **Security choices:**
  - PDO prepared statements with emulation turned off, so SQL injection does not work.
  - Passwords stored with `password_hash`.
  - Sessions bound to the client IP (turn off with `BIND_SESSION_TO_IP` in `db.php` if the grader gets `error=session_mismatch`).
  - Withdraw is one atomic `UPDATE ... WHERE balance >= ?`, so concurrent requests cannot overdraw.
  - Its own database `bank6` and a limited DB user `bank6app`. The DB password is generated randomly at install and is not in this repo.
  - App files are `640 root:www-data`.
- **Safe for SPHERE:** no firewall, sshd or network changes. Packages are installed only if missing.
- The test suite also tries a SQL injection login and checks it is refused.

`login.php` and `manage.php` reuse our CTF1 code. `db.php`, `register.php` and
`logout.php` were rebuilt for CTF2 to match the same design.

## Incident: grader could not reach blueserver (Nov 23, 2026)

**Status:** open. The link between bluerouter and blueserver is dead. An email
asking the instructor to restore it was drafted; whether it was sent and any
reply are unknown. All times UTC.

### Symptom

Team 6's blue score froze while other teams kept rising. Scoreboard at the time (Blue / Red):

| Team | Blue | Red |
|---|---|---|
| T1 | 1,758,679 | 8,844 |
| T2 | 694,571 | 65,838 |
| T3 | 1,548,301 | 128 |
| T4 | 1,646,920 | 1,148 |
| T5 | 743,609 | 695 |
| **T6** | **1,400,269** | **184** |

### What we tried, in order

Everything was read-only unless it says otherwise.

| # | Where | What we did | Key output | Result |
|---|---|---|---|---|
| 1 | blueserver | Checked for a DDoS with `ss -ant` and `top` | 1 ESTAB, 7 LISTEN, no SYN-RECV; load 0.00, 94% idle | No flood. Ruled out. |
| 2 | blueserver | Read Apache logs | `access.log` empty; `access.log.1` last written **Nov 23 22:31**; earlier days show the same 100 `1.1.x.x` IPs with `curl/7.74.0` doing register/login/deposit/withdraw | Traffic is the legit grader, not spoofing. Traffic just stopped. |
| 3 | blueserver | Checked services, firewall and the app | `ss -tlnp`: sshd :22, apache2 :80, mariadb 127.0.0.1:3306, systemd-resolved 53/5355. `nft list ruleset` empty. `curl localhost` → 200. `login.php?user=test&pass=test` → `error=bad_credentials`. `php -m` lists mysqli and mysqlnd | App and DB work. The mysqli startup warning is harmless. |
| 4 | blueserver | Backdoor hunt | `tcpdump -i any`: only LLDP, ARP, IPv6 RS. `ss -tunap`: only our SSH session. Raw/UDP sockets normal. Root crontab empty, `/etc/cron.d` standard. Two `authorized_keys` with no comments. 25 login-shell accounts (class and staff). Services normal. No PHP changed recently | Clean. (Key fingerprints not yet compared.) |
| 5 | blueserver | Requests per minute from the log | Normal ~75–140/min. 21:59 → 11, 22:00 → 37, then recovered. 22:26 → 9, 22:27 → 0, 22:28 → 11, 22:29 → 67, 22:30 → 2, 22:31 → 11, last at **22:31:26**, then nothing | Stuttered twice, then died. |
| 6 | blueserver | `journalctl` for SSH | Logins as `usc430hdfn` from `172.30.0.1` every ~30 s, key `SHA256:lCVZ9eiDETLNliakCSuigxPAAXqpLiSZHBv7Kr0LL4A`, each disconnecting immediately | *(Inference)* Automation (a teammate's script or testbed check). Unconfirmed. |
| 7 | bluerouter | Load, counters, `tcpdump`, `ip neigh` | Load 0, no interface errors. A legit SYN `1.1.219.32 → 4.4.4.4:80` arrives on `enp2s4f0`; router sends `ARP who-has 4.4.4.4` 3× with no reply, then ICMP host unreachable to the client. `ip neigh`: `4.4.4.4 FAILED`. All `1.1.x` neighbors share MAC `06:83:6a:0c:74:ad` | Router is fine; blueserver never answers ARP. |
| 8 | bluerouter | **Change:** `sudo ip neigh replace 4.4.4.4 lladdr 66:3d:68:3d:3d:cf dev enp2s3f0`, then ping 4.4.4.4 | 100% packet loss | **Didn't work.** Not an ARP problem. This entry is still in place and must be removed. |
| 9 | blueserver | `tcpdump -i enp2s3f0 icmp` during the pings, and interface counters | 0 packets captured. RX 4358582 → 4358583 (+1, an LLDP frame). TX stuck at 2883044 | Frames from the router never arrive. |
| 10 | both | **Change:** `ip link set enp2s3f0 down` / `up` on both ends | Still 0 received | **Didn't work.** |
| 11 | — | Concluded and escalated | — | Link is dead. Drafted email to the instructor to restore it. |

### Conclusion

- The testbed link between bluerouter (`enp2s3f0`) and blueserver (`enp2s3f0`) has dropped all frames since about **22:31 on Nov 23**. Traffic leaves the router and never reaches the server.
- Neither node shows signs of compromise, misconfiguration or overload.
- *(Inference)* The stutters before the failure fit a red-team flood saturating the 10 Mbps link, which may have triggered it. We could not confirm this from inside the nodes.
- We cannot fix the link from inside the experiment. It needs the instructor or SPHERE staff.

### What worked and what didn't

- **Worked (for diagnosis):** per-minute request counts from the access log; `tcpdump` on both ends at once; comparing interface RX/TX counters before and after a ping.
- **Didn't work (as fixes):** a static ARP entry on the router; bouncing the interface on both ends.

### Open items

- [ ] Get the instructor's reply or the link restored. Check whether the email was sent.
- [ ] Remove the test static neighbor on bluerouter: `sudo ip neigh del 4.4.4.4 dev enp2s3f0`
- [ ] Check for ARP spoofing on bluerouter `enp2s4f0`: `sudo tcpdump -e -n -i enp2s4f0 arp` and look for two MACs claiming the same IP.
- [ ] Confirm with teammates who owns the 30-second `usc430hdfn` SSH logins.
- [ ] Compare the `authorized_keys` fingerprints against known teammates.
- [ ] Check bluerouter `last` and `journalctl` for 21:50–22:35 on Nov 23.
- [ ] Once the link is back, run `sudo bash ~/setup-bank.sh test` on blueserver to confirm Milestones 1 and 2.
- [ ] Once the link is back, consider rate limiting on bluerouter with `nft` (not persistent) and allow-listing the legit `1.1.x.x` client IPs.
