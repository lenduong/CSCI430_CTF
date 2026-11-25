# CSCI430 CTF: Team 6

Blue-team (and supporting) work for Team 6 in the CSCI430 capture-the-flag
projects. CTF2 continues CTF1: we defend **blueserver** (Apache + PHP bank app
with MariaDB) and **bluerouter**, while another team's red server attacks us.

## Repository layout

| Path | What it is |
|---|---|
| `setup/setup-bank.sh` | Deploys and tests our bank app on blueserver for CTF2 Milestones 1 and 2 |
| `setup/README.md` | How to run `setup-bank.sh` and what each endpoint returns |
| `docs/incident-2026-11-23-link-outage.md` | Incident report for the Nov 23 outage where the grader could not reach blueserver |

## Code so far

### Bank app setup (`setup/setup-bank.sh`)

One script with four modes, all run as root on blueserver:

| Mode | What it does |
|---|---|
| `check` | Tests the app that is already there. Changes nothing. |
| `install` | Backs up `/var/www/html` to `/root/bank-backups/`, deploys our app, then runs the tests. |
| `test` | Re-runs the Milestone 1 and 2 tests at any time. |
| `restore` | Puts the latest backup of `/var/www/html` back. |

What the deployed app does:

- **Milestone 1:** `register.php`, `login.php` (sets a `BANKSESSID` cookie).
- **Milestone 2:** `manage.php` deposit, withdraw (refused when funds are short), balance and close; `logout.php` invalidates the session on the server.
- **Security choices carried over from CTF1:**
  - PDO prepared statements with emulation turned off, so SQL injection does not work.
  - Passwords stored with `password_hash`. Every password is accepted, as the spec requires.
  - Sessions bound to the client IP (can be turned off in `db.php` with `BIND_SESSION_TO_IP`).
  - Withdraw is one atomic `UPDATE ... WHERE balance >= ?`, so concurrent requests cannot overdraw an account.
  - Its own database (`bank6`) and a limited DB user (`bank6app`). The DB password is generated randomly at install time and is not stored in this repo.
  - App files set to `640 root:www-data`.
- **Safe for SPHERE:** no firewall, sshd or network changes. Packages are installed only if missing.
- The test suite also tries a SQL injection login and checks that it is refused.

`login.php` and `manage.php` are the same code we used in CTF1. `db.php`,
`register.php` and `logout.php` were rebuilt for CTF2 to match the CTF1 design.

### CTF1 hardening toolkit (not in this repo yet)

In CTF1 we used a separate `hardening/` folder of scripts on blueserver. It is
kept outside this repo for now. In run order:

1. `00-audit.sh`: read-only survey for backdoors, rogue services, cron jobs and keys. It found a passwordless-root `test` account in `/etc/sudoers.d/`, which we removed.
2. `01-app-perms.sh`: locks down docroot permissions and hides DB credentials.
3. `02-php-hardening.sh`: disables dangerous PHP functions, hides the PHP version, blocks remote includes.
4. `03-apache-hardening.sh`: no directory listing, hidden server banner, safe options.
5. `04-monitor.sh`: flags attack traffic in the access log by request content.
6. `05-iptables-safe.sh`: optional, conservative rate limits with an auto-flush watchdog.

Guides in that folder: `close-backdoors-guide.md`, `cookie-sniffing-defense.md` and `COMMANDS.md`.

Ground rules we follow: never break SSH, never blanket-block IPs (the grader's
clients share the attacker network), accept every password, and apply iptables
last.

## Incidents

- **Nov 23, 2026, link outage:** from 22:31 UTC the link between bluerouter and blueserver dropped all frames, so the grader could not reach the bank app and our blue score froze. Both nodes were healthy. Reported to the instructor. Details in [docs/incident-2026-11-23-link-outage.md](docs/incident-2026-11-23-link-outage.md).
