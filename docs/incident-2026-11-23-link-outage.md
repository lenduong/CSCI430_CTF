# Incident report: blueserver unreachable from the grader (Nov 23, 2026)

**Team:** 6 (blue) · **Hosts:** blueserver, bluerouter · **Status:** reported to instructor, waiting for the link to be restored

All times are UTC. Every finding below comes from command output collected on
the nodes during a live debugging session on the evening of Nov 24. Statements
marked *(inference)* are our interpretation, not something we directly observed.

## Summary

Starting around 22:31 on Nov 23, the grader's clients could no longer reach the
bank app on blueserver, so Team 6's blue score stopped increasing while other
teams kept scoring. Both nodes were healthy and showed no sign of compromise.
The fault is in the testbed link between bluerouter and blueserver: frames sent
by bluerouter never arrive on blueserver, and blueserver sends nothing back.
We cannot repair that link from inside the experiment, so we reported it to the
instructor.

## Symptom

Blue score frozen for Team 6 while other teams rose. Scoreboard at the time (Blue / Red):

| Team | Blue | Red |
|---|---|---|
| T1 | 1,758,679 | 8,844 |
| T2 | 694,571 | 65,838 |
| T3 | 1,548,301 | 128 |
| T4 | 1,646,920 | 1,148 |
| T5 | 743,609 | 695 |
| **T6** | **1,400,269** | **184** |

## Timeline (from Apache access log on blueserver)

Legitimate grader traffic is 100 distinct `1.1.x.x` clients using `curl/7.74.0`
for register, login, deposit and withdraw. This is the same pattern as on
earlier days. Normal rate is about 75 to 140 requests per minute.

| Time (Nov 23) | Requests/min | Note |
|---|---|---|
| before 21:59 | ~75–140 | normal |
| 21:59 | 11 | first dip |
| 22:00 | 37 | dip, then recovers |
| 22:26 | 9 | stutter starts |
| 22:27 | 0 | |
| 22:28 | 11 | |
| 22:29 | 67 | |
| 22:30 | 2 | |
| 22:31 | 11 | last request at **22:31:26** |
| after 22:31:26 | 0 | nothing since; `access.log` empty after rotation |

## What we checked

### blueserver (healthy)

- Addressing: `4.4.4.4/8` on `enp2s3f0`, routes to `1.1.0.0/16` and `1.2.0.0/16` via `4.4.4.1`. Management address `172.30.0.12` on `enp2s2f0`.
- Apache is running on port 80 and answers locally. `login.php` returns `error=bad_credentials` for a bad login, which shows PHP and the database both work.
- A mysqli startup warning appears, but `php -m` lists mysqli as loaded, so it is harmless.
- No firewall rules (nftables, iptables and ufw are all empty). Load average 0.00.
- No unknown listening ports, no unexpected outbound connections, no suspicious services or cron jobs, and no PHP file under `/var/www` changed in the last 3 days.
- SSH logins as `usc430hdfn` from `172.30.0.1` every ~30 seconds with the same key, disconnecting immediately. *(Inference: this is automation, for example a teammate's or the testbed's health check. Not yet confirmed with teammates.)*
- Many class and staff accounts have a bash shell. These are provisioned accounts and were not judged as findings.

### bluerouter (healthy, but cannot reach blueserver)

- Addressing: `4.4.4.1` on `enp2s3f0` (toward blueserver), `1.1.1.2` on `enp2s4f0` (toward the clients). Load 0.00, no flood visible.
- `tcpdump` shows a client SYN from `1.1.219.32` to `4.4.4.4:80` arriving on `enp2s4f0`.
- The router then sends `ARP who-has 4.4.4.4` three times and gets no reply, and returns ICMP host unreachable to the client.
- `ip neigh` shows `4.4.4.4 FAILED`.
- All `1.1.x.x` neighbors share one MAC address (`06:83:6a:0c:74:ad`). *(Inference: this is the client-side gateway, which is normal. An ARP spoofing check has not been run yet.)*

### Isolation test

1. On bluerouter we set a static neighbor entry for `4.4.4.4` pointing to blueserver's real MAC, which removes ARP from the picture. Ping was still 100% loss.
2. At the same time, `tcpdump` on blueserver's `enp2s3f0` captured **0 packets**. The interface RX counter rose by only 1 packet (272 bytes, an LLDP frame) and the TX counter did not move.
3. Bringing `enp2s3f0` down and up on both ends did not help.

## Conclusion

- The testbed link between bluerouter and blueserver has dropped all frames since about 22:31 on Nov 23. Traffic leaves bluerouter but never reaches blueserver.
- Neither node shows signs of compromise, misconfiguration or overload.
- *(Inference)* The stutters before the failure fit a flood from a red team saturating the 10 Mbps link, which could have triggered the fault. We cannot confirm this from inside the nodes.
- We reported the issue to the instructor and asked for the link to be restored.

## Follow-ups

- [ ] Remove the temporary static neighbor entry on bluerouter: `sudo ip neigh del 4.4.4.4 dev enp2s3f0`
- [ ] Once the link is back, check for ARP spoofing on `enp2s4f0` (compare the `1.1.x.x` gateway MAC over time, watch for gratuitous ARPs).
- [ ] Confirm with teammates who owns the 30-second SSH logins as `usc430hdfn`.
- [ ] Check the bluerouter journal and `last` for 21:50 to 22:35 on Nov 23.
- [ ] Re-run `sudo bash ~/setup-bank.sh test` after the link returns to confirm Milestones 1 and 2.
