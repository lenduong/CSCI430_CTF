# Bank app setup for CTF2 Milestones 1 and 2 (Team 6 blueserver)

`setup-bank.sh` puts our CTF1 bank app on blueserver and then tests both milestones.

- **Milestone 1:** register works, login works with that account, and login sets a cookie (`BANKSESSID`).
- **Milestone 2:** deposit, withdraw (refused when funds are short, and still shows the balance), balance, close, and logout all work.

## What it reuses from CTF1
- `login.php` and `manage.php` are the same code as `hardening/COMMANDS.md` step 9. Sessions are bound to the client IP, and withdraw is one atomic `UPDATE ... WHERE balance >= ?`.
- `hardening.zip` did not contain `db.php`, `register.php` or `logout.php`. The script rebuilds them to match: PDO prepared statements with emulation off, `password_hash`, and a limited DB user.
- File permissions match `01-app-perms.sh`: `640 root:www-data`.

## Safe for SPHERE
- It makes **no** iptables, firewall, sshd or network changes.
- It backs up `/var/www/html` to `/root/bank-backups/` before it writes anything.
- It creates a **new** database `bank6` with user `bank6app`. The sample app's existing database is left alone.
- It installs packages only if something is missing (apache2, mariadb-server, libapache2-mod-php, php-mysql, curl).

## How to run it

1. Get the script onto blueserver. From the team6blue XDC, after you download it there:
   ```bash
   scp setup-bank.sh blueserver:~
   ssh blueserver
   ```
   You can also open `nano ~/setup-bank.sh` on blueserver and paste the file in.

2. **Test the existing app first.** This changes nothing:
   ```bash
   sudo bash ~/setup-bank.sh check
   ```
   If every line is PASS, the existing app already meets the milestones. You can stop here or continue to step 3 for the hardened version.

3. **Install our app.** This also re-runs the test when it finishes:
   ```bash
   sudo bash ~/setup-bank.sh install
   ```
   The last line should be `ALL CHECKS PASSED - Milestone 1 and 2 are good on http://<ip>/`.

4. **Re-test any time,** for example after each hardening step or after a backdoor cleanup:
   ```bash
   sudo bash ~/setup-bank.sh test
   ```

5. **Undo:** `sudo bash ~/setup-bank.sh restore` puts the most recent backup of `/var/www/html` back.

## If something goes wrong
- **`Could not run mysql as root`:** MySQL root has a password. Run `sudo MYSQL_ROOT_PASS='thepass' bash ~/setup-bank.sh install`.
- **Unwanted IP binding:** if the grader ever gets `error=session_mismatch` (for example, because it sits behind a proxy), set `BIND_SESSION_TO_IP` to `false` in `/var/www/html/db.php`. No restart is needed.
- **Running `install` again** is safe. It takes a new backup, keeps all existing accounts, rewrites the five PHP files and rotates the DB password inside `db.php`.

## Endpoints and their responses
| Request | Response |
|---|---|
| `register.php?user=A&pass=B` | `registered user=A`, or `error=user_exists` |
| `login.php?user=A&pass=B` | `login=ok user=A` and the `BANKSESSID` cookie, or `error=bad_credentials` |
| `manage.php?action=deposit&amount=D` | `balance=X` |
| `manage.php?action=withdraw&amount=D` | `balance=X`, or `error=insufficient_funds balance=X` |
| `manage.php?action=balance` | `balance=X` |
| `manage.php?action=close` | `account=closed` |
| `logout.php` | `logout=ok` (the cookie is invalidated on the server) |
