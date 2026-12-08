# Deploying GT Edge Endpoint Manager

## Quick install (recommended)

On an Ubuntu 22.04+ or Debian 12+ server (2 GB RAM, 10 GB disk minimum). On x86_64 the CPU must report AVX2 (Intel Haswell 2013 / AMD 2015 or newer); in a virtual machine set the CPU type to `host` (Proxmox) or host-passthrough (KVM), because generic CPU types hide it. The installer checks first and stops with instructions (exit code 132 / "Illegal instruction" in the image build was this problem in 0.6.0). `--allow-no-avx2` installs anyway with streaming to object storage and archive reads turned off:

```bash
git clone https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager.git && cd GT-Edge-Endpoint-Manager
sudo ./install-gt-edge-endpoint-manager.sh
```

The installer asks two questions up front:

1. **How Desktop apps reach the server**
   - **Cloudflare hostname** (like the GT Edge AI OS server's Cloudflare install): you paste a Cloudflare API token, pick the account and enter a hostname such as `obs.example.com`. The installer creates a Cloudflare Tunnel and a proxied DNS record, and sets minimum TLS 1.3 for that hostname. No inbound port is opened on the server.
   - **IP address / LAN**: the server serves HTTPS itself on `https://<ip>:8088`, TLS 1.3 only, with your certificate or a generated one (Desktop pins its fingerprint).
2. **Encrypted volume for the database** (LUKS2), unless the machine already has full-disk encryption.

It then installs Docker, generates all secrets, starts the stack, waits for the health check and adds the hardened `gt-edge-endpoint-manager` systemd unit (launchd on a Mac, see [MACOS.md](MACOS.md)) so it starts at boot, makes the installed code read-only and immutable ([TAMPER.md](TAMPER.md)) and adds the `sudo gt-edge-em` admin command and the `endpoint-manager` operator menu (below).

### Cloudflare API token

Create at dash.cloudflare.com → My Profile → API Tokens → Create Custom Token:

| Permission | Why |
|---|---|
| Account → Cloudflare Tunnel → Edit | create the tunnel and its route |
| Zone → Zone → Read | find the zone for your hostname |
| Zone → DNS → Edit | create the CNAME to the tunnel |
| Zone → Zone Settings → Edit | TLS 1.3 on, Always Use HTTPS, zone-wide minimum TLS if you choose it |
| Zone → SSL and Certificates → Edit | per-hostname minimum TLS 1.3 |

The token is held in memory only for the length of the install, passed to `curl` on stdin (so it never appears in the process list), and forgotten at the end. Only the tunnel's run token is saved, in `secrets/tunnel.env` (mode 600), because `cloudflared` needs it.

If per-hostname TLS settings are not available on your plan, the installer offers the zone-wide minimum TLS 1.3 setting and asks first, because it applies to every hostname in the zone.

### Unattended

```bash
sudo CF_API_TOKEN=… CF_ACCOUNT_ID=… OBS_HOSTNAME=obs.example.com OBS_ENCRYPT_VOLUME=yes OBS_VOLUME_GB=100 \
  ./install-gt-edge-endpoint-manager.sh --mode cloudflare --unattended
sudo OBS_IP=10.0.0.5 OBS_ENCRYPT_VOLUME=no ./install-gt-edge-endpoint-manager.sh --mode ip --unattended
# with scheduled Backblaze B2 backups (keyID and applicationKey from the Backblaze console):
sudo CF_API_TOKEN=… CF_ACCOUNT_ID=… OBS_HOSTNAME=obs.example.com OBS_BACKUP_PROVIDER=b2 OBS_BACKUP_BUCKET=audit-backups \
  OBS_BACKUP_REGION=us-west-004 OBS_BACKUP_KEY_ID=… OBS_BACKUP_APP_KEY=… ./install-gt-edge-endpoint-manager.sh --mode cloudflare --unattended
```

### Validate the installation, super admin login and users (0.6.2)

```bash
sudo ./install-gt-edge-endpoint-manager.sh --validate                         # check everything, PASS / FAIL / NOTE per item; safe to rerun any time
sudo ./install-gt-edge-endpoint-manager.sh --reset-admin [email]              # new super admin password, shown once on your terminal
sudo ./install-gt-edge-endpoint-manager.sh --add-user <email> <admin|auditor|security> [name]
```

At the end of an install the super admin's address, username and password are shown once on the installer's terminal (scroll up in the output; with no terminal, in a root-only file the installer names). The server keeps only a hash. You are asked to choose a new password at first sign-in. The setup token in `secrets/obs_admin_token` keeps working as a break-glass sign-in.

Once signed in, the super admin adds the people who manage the server under **Settings, Users**: add (a temporary password is shown once), change role, disable and re-enable, reset password. Roles: `admin` (manages the server, users, keys, settings and sees everything), `auditor` (search, verify, export, read conversation text) and `security` (events and access logs, no conversation text). Users can also sign in with single sign-on, see [SSO.md](SSO.md); the role set for their email applies.

### The operator menu: `endpoint-manager` (0.6.7.1)

The installer also adds the `endpoint-manager` command (`/usr/local/bin/endpoint-manager`). After the first install, sign in to the server over SSH and type:

```bash
endpoint-manager
```

It asks for sudo by itself and shows what is installed (version, folder, running or not) and a numbered menu:

```
What would you like to do?
  1) New install
  2) Upgrade
  3) Full installation wipe (not recoverable)
  4) Validate the installation and generate a new super admin password
  5) Add a user
  6) Quit
```

1. **New install**: asks which release to install (newest first, from the GitHub releases) and runs that release's installer. When an installation is already there it asks first, then installs side by side (own folder, stack name, port and database volume); the existing one is not touched.
2. **Upgrade**: shows the installed version and the newer published releases on GitHub, and you choose which one. That release is downloaded to a temporary folder (removed afterwards) and its installer upgrades in place: database dump and code copy first, then the new code, migrations and new settings, and an automatic roll back if the new version does not become healthy. Older versions are not offered, because database changes only go forward; to go back, use the safety copy the upgrade saves in `/var/backups/gt-edge-em`.
3. **Full installation wipe (not recoverable)**: removes the containers, the database (users, records, audit trail), keys, settings, certificates, Desktop configs, the service and the encrypted volume. You must type `NUCLEAR WIPE <this host's name>`. A last safety dump is still written to `/var/backups/gt-edge-em` (root only) first; the installation itself cannot be undone, and paired Desktop apps must be enrolled again. `endpoint-manager` stays, so you can choose New install next.
4. **Validate the installation and generate a new super admin password**: runs every health check with a PASS, FAIL or NOTE line each, then creates or resets the super admin and shows the new password once on your terminal. It is never written to a log.
5. **Add a user**: asks the full name, email and role (1 admin, 2 auditor, 3 security), creates the user and shows a temporary password once.
6. **Quit**.

With two or more installations on the host, it asks which one. Everything works over plain SSH with no graphical session.

For scripts, the same without the menu:

| Command | Menu option |
|---|---|
| `endpoint-manager versions` | installed version and the published releases |
| `endpoint-manager install [--version X] [-- <installer options>]` | 1 |
| `endpoint-manager upgrade --version X\|latest --yes [--dir D]` | 2 |
| `endpoint-manager wipe --confirm "NUCLEAR WIPE <host>" [--dir D]` | 3 |
| `endpoint-manager validate [--email E] [--dir D]` (`check` for the health checks only) | 4 |
| `endpoint-manager add-user --email E --role admin\|auditor\|security [--name "N"] [--dir D]` | 5 |

`endpoint-manager help` lists them. The releases list comes from `https://api.github.com/repos/GT-Edge-AI/GT-Edge-Endpoint-Manager/releases` (published releases only, no drafts or pre-releases); if that cannot be read, the repository tags are used.

### Running the installer again: the menu (0.6.6, same six choices since 0.6.7.1)

If the installer finds an existing GT Edge Endpoint Manager (`/opt/gt-edge-em`, or any other folder with its stack) or an old GT Log Server (`/opt/gt-log`, `/opt/gt-obs`), or leftovers of one, it never overwrites anything silently. It shows what it found (version, running or stopped, data) and the same menu as `endpoint-manager`:

1. **New install**: side by side. A fresh folder, stack name, port and database volume; the existing one is not touched. Or, when nothing is running, a clean install over leftovers.
2. **Upgrade**: to the release this installer came with. Keeps all data. Backs up the database and settings first, replaces the code, applies migrations, adds new settings, rolls back if the new version does not become healthy. An old GT Log Server is migrated (see MIGRATION.md). If there is no super admin with a password, one is created and its password is shown once. (To choose a version, use `endpoint-manager`.)
3. **Full installation wipe (not recoverable)**: takes a safety dump first, then needs the typed phrase `NUCLEAR WIPE <this host's name>` (or `--confirm "NUCLEAR WIPE <host>"`), removes containers, volumes, encrypted volume, services and files, and installs cleanly (`--no-reinstall` to only remove).
4. **Validate and new super admin password**: runs `--validate`, then creates or resets the super admin and shows the password once. Also works when no admin exists. It never touches a user with another role.
5. **Add a user**: email, full name and role.
6. **Quit**.

Desktop config files, Google Workspace sign-in and the Postgres connector are no longer in this menu (0.6.6 had them under "Other"); use their flags below.

Non-interactive flags (they replace the menu; existing flags keep working):

| Flag | Menu option |
|---|---|
| `--new-install [--dir D] [--port P]` | 1 |
| `--upgrade [--dir D]` | 2 |
| `--wipe --confirm "NUCLEAR WIPE <host>" [--no-reinstall]` | 3 |
| `--validate-and-reset-admin` | 4 |
| `--add-user <email> <admin\|auditor\|security> [name]` | 5 |
| `--validate`, `--reset-admin`, `--desktop-config` (with `--require-send`), `--configure-sso`, `--postgres-connector`, `--migrate` | as before |

Unattended runs with an existing install and no flag stop and print these flags instead of choosing for you.

### Connect Desktop apps and Google sign-in (0.6.3)

```bash
sudo ./install-gt-edge-endpoint-manager.sh --desktop-config ["Tom's MacBook"] [days]   # encrypted, signed config file for GT Edge Desktop (or in the console)
sudo ./install-gt-edge-endpoint-manager.sh --configure-sso                            # Google Workspace sign-in, with admin approval of new people
```

The config file is saved in `desktop-configs/` (root only) and holds no API key, only a one-time enrollment code. Details: [DESKTOP_CONFIG.md](DESKTOP_CONFIG.md) and [SSO.md](SSO.md). The HTTPS certificate fingerprint is shown at the end of the install, in `--validate` and in the console's Connect Desktop step.

### If the installer says the server is not healthy

Check the server yourself. In IP / LAN mode (HTTPS, self-signed certificate) run `curl -k https://<server IP>:8088/healthz`; behind the Cloudflare Tunnel run `curl http://127.0.0.1:8088/healthz`. A healthy server answers `{"ok":true,"db":"up",...}`. Installers before 0.6.2 probed with the wrong scheme and could report a working server as unhealthy; `git pull` and re-run `sudo ./install-gt-edge-endpoint-manager.sh` (it keeps your volume, secrets and certificates).

## After install

Everything after installation is done in the web console. No commands, configuration files or SQL are needed.

1. Open the server address and sign in with the setup token: `sudo cat /opt/gt-edge-em/secrets/obs_admin_token`.
2. The **setup guide** opens and walks through:
   1. your own admin account (a temporary password is shown once; you choose your own at first sign-in);
   2. object storage: provider (AWS S3, Cloudflare R2, Backblaze B2, MinIO or other S3-compatible), bucket and keys, with a **Test connection** button; saving always tests first;
   3. streaming to object storage and how long to keep records on the server;
   4. encryption: status of the master key and storage keys, automatic rotation;
   5. scheduled, encrypted backups, with **Back up now**;
   6. single sign-on (optional) with a **Test provider** button, and more users with their roles;
   7. your first Desktop API key and the address to paste into GT Edge Desktop.
   Steps can be skipped and finished later; the overview shows what is still open, and everything stays changeable under **Settings**.
3. In GT Edge Desktop (4.3.43 or later) → Settings → GT Edge Endpoint Manager, turn it on, paste the address and key, press **Test connection**, and select what to send (Conversations is off until selected).
4. Once personal accounts or single sign-on work, consider turning off the setup-token sign-in (`OBS_LOCAL_ADMIN_LOGIN=false`).
5. Back up `secrets/obs_encryption_keys` (the master key) and, if present, `secrets/backup_keys` somewhere separate ([SECURITY.md](SECURITY.md)). Without the master key, neither the database nor the archive in object storage can be read.
6. Test the restore procedure once ([BACKUP.md](BACKUP.md)).

Settings given in `.env` or secret files still work and override the console; the console shows them as "set by server". On servers upgraded from 0.3.0, remove `OBS_LAKE_ENABLED`, `OBS_LAKE_FLUSH_SECONDS`, `OBS_OIDC_PROVIDER_NAME` and `OBS_OIDC_ALLOWED_DOMAINS` from `.env` if they were only copied from the example file, so that they can be managed in the console.

## Names, and installations of GT Log Server

From 0.6.5 the product is **GT Edge Endpoint Manager**, with one set of names: `/opt/gt-edge-em`, the `gt-edge-em` Docker Compose project (volume `gt-edge-em_pgdata`), `/var/lib/gt-edge-em` and `/etc/gt-edge-em` for the optional encrypted volume, the `gt-edge-endpoint-manager.service` systemd unit (launchd `ai.gtedge.endpoint-manager` on a Mac) and the host command `sudo gt-edge-em`. A GT Log Server installation (`/opt/gt-log`, or `/opt/gt-obs`) is not upgraded in place: the installer finds it and migrates it once, keeping its data, settings, keys, Deployment country lock and host binding. See [MIGRATION.md](MIGRATION.md).

Kept on purpose (not product names): the `OBS_` setting prefix, secret file names (`obs_admin_token`, `obs_encryption_keys`), API paths, the `gtobs_` API key prefix, the `obs` database, and the identifiers inside signed data.

## Layout (`/opt/gt-edge-em`)

| Path | What |
|---|---|
| `.env` | settings (no secrets), mode 600 |
| `secrets/` | database password, admin token, encryption keys, backup key, backup storage credentials, DB CA key, tunnel token; directory 700 (root only) |
| `certs/db/` | database TLS certificate and CA certificate |
| `certs/https/` | IP/LAN mode HTTPS certificate |
| `docker-compose.yml` | `db` (PostgreSQL 17), `app`, `cloudflared` (profile `cloudflare`) |

## Manual / existing PostgreSQL

The app needs Node 20+ and PostgreSQL 13+. Migrations run automatically at start.

```bash
npm ci --omit=dev
export DATABASE_URL=postgres://obs@db.internal:5432/obs OBS_DB_PASSWORD_FILE=/run/secrets/pgpass
export OBS_DB_SSLMODE=verify-full OBS_DB_SSL_CA_FILE=/etc/ssl/obs-db-ca.crt
export OBS_ENCRYPTION_KEYS_FILE=/run/secrets/obs_keys          # create with: node src/cli.js gen-encryption-key
export OBS_ADMIN_TOKEN_FILE=/run/secrets/obs_admin_token
export OBS_PUBLIC_URL=https://obs.example.com OBS_TRUST_PROXY=true
node src/server.js
```

Behind your own reverse proxy (nginx, Caddy, a load balancer): terminate **TLS 1.3 only** there (`ssl_protocols TLSv1.3;`), forward `X-Forwarded-Proto: https` and `X-Forwarded-For`, set `OBS_TRUST_PROXY=true`, and keep the app port private. The app only trusts forwarded headers from private/loopback addresses.

## Configuration reference

See `.env.example`. Every secret can also be given as a file with the `_FILE` suffix: `DATABASE_URL_FILE`, `OBS_DB_PASSWORD_FILE`, `OBS_ADMIN_TOKEN_FILE`, `OBS_OIDC_CLIENT_SECRET_FILE`, `OBS_ENCRYPTION_KEYS_FILE`, `OBS_BACKUP_KEYS_FILE`, `OBS_BACKUP_S3_ACCESS_KEY_ID_FILE`, `OBS_BACKUP_S3_SECRET_ACCESS_KEY_FILE`.

| Variable | Default | |
|---|---|---|
| `DATABASE_URL` | (required) | PostgreSQL URL. TLS options in the URL are ignored; use the two below. |
| `OBS_DB_SSLMODE` | `require` | `verify-full` (compose default), `require`, or `disable` (tests only) |
| `OBS_DB_SSL_CA_FILE` | | CA for `verify-full` |
| `OBS_ENCRYPTION_KEYS` | (required) | `kid:base64key[,kid:base64key…]`, first one encrypts |
| `OBS_PUBLIC_URL` | `http://localhost:8088` | address shown to admins and returned with keys |
| `OBS_HOST` / `OBS_PORT` | `0.0.0.0` / `8088` | bind address |
| `OBS_TLS_CERT` / `OBS_TLS_KEY` | | serve HTTPS directly (TLS 1.3 only) |
| `OBS_TRUST_PROXY` | `false` | trust `X-Forwarded-*` from private addresses |
| `OBS_REQUIRE_HTTPS` | `true` | refuse non-TLS requests (except from localhost) |
| `OBS_LOCAL_RETENTION` | `30 days` | initial local retention in days, weeks or months (`90 days`, `12 weeks`, `6 months`); change in the UI. `OBS_RETENTION_DAYS` (0.1/0.2) is still honoured when this is not set |
| `OBS_SEARCHABLE_MESSAGES` | `true` | keep log message text searchable |
| `OBS_ADMIN_TOKEN` | | break-glass admin login and API bearer token |
| `OBS_OIDC_*` | | single sign-on, see SSO.md |
| `OBS_CAPTURE_CONTENT` | `true` | store conversation prompt and response text; `false` keeps only who, when, model, sizes and fingerprints |
| `OBS_REDACTION` | `off` | `pii` or `custom` (`OBS_REDACT_PATTERNS`) to redact personal data and secrets in conversation text before storage |
| `OBS_MAX_CONTENT_BYTES` | `262144` | longest prompt or response stored; longer text is cut and marked |
| `OBS_ACCEPT_METRICS`, `OBS_ACCEPT_API_CALLS`, `OBS_ACCEPT_LOGS` | `true` | switch a category off on the server; ignored items are counted, not stored |
| `OBS_FORWARDING` | `true` | `false` turns log forwarding to SIEM tools off for the whole server (destinations are configured in the console, all off by default; [FORWARDING.md](FORWARDING.md)) |
| `OBS_FORWARDING_INTERVAL_SECONDS` | `5` | how often new records are forwarded |
| `OBS_BACKUP_*` | | scheduled encrypted backups to S3-compatible storage, see [BACKUP.md](BACKUP.md) |
| `OBS_LAKE_ENABLED` | `false` | stream every record to the same storage as an Iceberg table; see [SQL_ANALYTICS.md](SQL_ANALYTICS.md) |
| `OBS_LAKE_FLUSH_SECONDS` | `5` | how often pending records are uploaded |
| `OBS_LAKE_*`, `OBS_DUCKDB_*` | | tenant, prefix, batch size, backlog alerts, archive query limits; see `.env.example` |

## Operations

```bash
cd /opt/gt-edge-em
docker compose ps                                   # status
docker compose logs -f app                          # logs
docker compose exec app node src/cli.js verify      # integrity check (exit 1 if broken)
docker compose exec app node src/cli.js head        # chain head, to note down externally
docker compose exec app node src/cli.js issue-key "Finance laptop"
docker compose exec app node src/cli.js backup-now  # encrypted backup to object storage now (see BACKUP.md)
docker compose exec app node src/cli.js backup-list
docker compose exec app node src/cli.js lake-status  # streaming to object storage: watermark, backlog, last error
docker compose exec app node src/cli.js lake-flush   # upload pending records now
docker compose exec app node src/cli.js verify-lake  # verify the hash chain of the archived records
docker compose exec db pg_dump -U obs obs | gzip > obs-$(date +%F).sql.gz   # manual dump (records stay encrypted)
```

Upgrades: pull the new version into `/opt/gt-edge-em`, then `docker compose --profile cloudflare up -d --build`. Migrations run at start.
