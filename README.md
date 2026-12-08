# GT Edge Endpoint Manager

GT Edge Endpoint Manager is a small, self-hosted server for your GT Edge Desktop apps. It decides what each Desktop app may use (endpoint profiles), and it keeps a tamper-evident audit trail of what they did. Many teams need both but don't have a SIEM or an MDM, or can't justify what they cost. It isn't trying to be either. It does the endpoint configuration and audit-trail parts well.

GT Edge Endpoint Manager was called GT Log Server up to version 0.6.4. A GT Log Server installation is moved over once by the installer; see [Migrating from GT Log Server](docs/MIGRATION.md).

## What it does

- **Configures GT Edge Desktop endpoints.** Endpoint profiles set which models a Desktop app may use (no Chinese model families), which engines (llama.cpp, Ollama), the data mode (this server's or stricter), inference providers, logging level, update channel and more. Each version is signed by the server. Desktop gets it in its config file, at enrollment and on every sync. See [ENDPOINT_PROFILES.md](docs/ENDPOINT_PROFILES.md).
- **Collects from GT Edge Desktop.** Each Desktop app can, if its user turns it on, send its Logs, model usage, access events and system details (CPU, GPU, memory, disk, OS, app version, Ollama and llama.cpp status) to your server. Apps push to the server; the server never reaches into your computers.
- **Keeps a tamper-evident record.** Every entry is linked to the one before it with a SHA-256 hash, and the database only accepts new entries. One click checks the whole history and shows whether anything was changed, inserted or removed.
- **Keeps what you need for as long as you need it.** Set a retention period in days, or put everything on legal hold. Older records leave a fingerprint behind, so the rest still checks out.
- **Makes audits easier.** Search and filter by device, time, level or text, then export to CSV or JSON. Every exported record carries its integrity hash, and every export carries a hash of the whole file. A small offline tool lets auditors check an export on their own.
- **Records who did what.** Issuing or revoking keys, changing profiles, signing in, changing retention, exporting and running integrity checks all land in an admin audit Log that is part of the same protected history.

## Security, built in

- **Encrypted in flight.** Desktop apps connect over HTTPS with TLS 1.3 or newer only. The server talks to its database over TLS 1.3 with full certificate checks.
- **Encrypted at rest.** Record contents are encrypted with AES-256-GCM before they reach the database, and the installer can place the database on an encrypted volume too (LUKS on Linux; FileVault on a Mac).
- **A key for every app.** The server issues one API key per Desktop app. Keys are shown once, stored only as fingerprints, and can be renamed, rotated or revoked at any time.
- **Tamper hardening.** Each release carries a signed list of its file hashes, checked at start and every few minutes. A change stops the server or puts it into read-only alert mode, is written to the audit trail and is reported to Desktop apps. The installed code is read-only and immutable, and the containers run read-only with no privileges. See [TAMPER.md](docs/TAMPER.md) for what this does and does not protect against.
- **Single sign-on.** Sign in to the web console with Google Workspace, Microsoft Entra ID, Okta or any OpenID Connect provider. Give auditors a read-only role.
- **Your server, your data.** Everything runs on hardware you control. Nothing is sent anywhere else.

## Getting started

You need a Linux server (Ubuntu 22.04+ or Debian 12+, x86-64 or arm64) or a Mac (macOS 13+, Apple Silicon or Intel). 2 GB of memory and 10 GB of disk is plenty to start.

```bash
git clone https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager.git
cd GT-Edge-Endpoint-Manager
sudo ./install-gt-edge-endpoint-manager.sh
```

Or in one line:

```bash
curl -fsSLO https://raw.githubusercontent.com/GT-Edge-AI/GT-Edge-Endpoint-Manager/main/install-gt-edge-endpoint-manager.sh && sudo bash install-gt-edge-endpoint-manager.sh
```

The installer guides you through two choices:

1. **How your Desktop apps reach the server.** Use a Cloudflare hostname (the installer asks for your Cloudflare API token and sets up a secure tunnel, the DNS record and a TLS 1.3 minimum for you, with no open inbound ports), or use the server's IP address on your own network.
2. **Whether to put the database on an encrypted volume** (Linux).

It installs Docker, creates every secret and certificate, starts the server with PostgreSQL in `/opt/gt-edge-em`, sets it to start at boot (`gt-edge-endpoint-manager.service`, or launchd on a Mac), and prints the address to open. On a Mac it uses Homebrew and Docker Desktop, OrbStack or Colima; see [MACOS.md](docs/MACOS.md).

The installer ends by showing a super admin sign-in (once, on your terminal) and checking the whole installation. You can check it again any time with `sudo ./install-gt-edge-endpoint-manager.sh --validate`, and show a new super admin password with `sudo ./install-gt-edge-endpoint-manager.sh --reset-admin`. The admin command line is `sudo gt-edge-em <command>` (for example `sudo gt-edge-em deployment`).

### After the install: `endpoint-manager`

Any time later, sign in to the server over SSH and type `endpoint-manager` (it asks for sudo by itself). It opens a guided menu:

```
What would you like to do?
  1) New install
  2) Upgrade
  3) Full installation wipe (not recoverable)
  4) Validate the installation and generate a new super admin password
  5) Add a user
  6) Quit
```

Upgrade shows the version you have and the newer releases on GitHub, and you choose which one to install. Scripts can do the same without the menu, for example `endpoint-manager upgrade --version latest --yes` or `endpoint-manager add-user --email sam@example.com --role auditor --name "Sam Lee"`; `endpoint-manager help` lists them. Details: [docs/DEPLOY.md](docs/DEPLOY.md#the-operator-menu-endpoint-manager-0671).

Then:

1. Open the address and sign in as the super admin. The setup guide asks where the server is deployed (permanent), then walks through storage, backups and users.
2. Under **Endpoints**, create an endpoint profile for each group of computers.
3. Connect GT Edge Desktop: under **API keys**, **Connect Desktop**, choose the profile and press **Create Desktop config**, and send the file to the person (tell them the passphrase separately). In Desktop they choose **Import config** and it is set up in one click. You can change a device's profile later; it picks up the change on its next sync.

For Google Workspace sign-in, run `sudo ./install-gt-edge-endpoint-manager.sh --configure-sso` (see [docs/SSO.md](docs/SSO.md)).

If you run the server in a virtual machine, set the VM's CPU type to **host** (Proxmox: Hardware, Processors, Type: host; KVM: host-passthrough). The embedded engine for streaming and archive reads needs the AVX2 CPU feature on x86-64, which generic CPU types hide. The installer checks this first and tells you if it is missing.

## Documentation

- [Deploying and operating](docs/DEPLOY.md)
- [Migrating from GT Log Server](docs/MIGRATION.md)
- [Endpoint profiles](docs/ENDPOINT_PROFILES.md)
- [Running on a Mac](docs/MACOS.md)
- [Tamper hardening and code integrity](docs/TAMPER.md)
- [Security model and key management](docs/SECURITY.md)
- [Single sign-on](docs/SSO.md)
- [Ingest protocol](docs/PROTOCOL.md)
- [GT Edge Desktop settings](docs/DESKTOP_CLIENT.md) and [config files](docs/DESKTOP_CONFIG.md)
- [Deployment country, host binding and backup watermarks](docs/DEPLOYMENT_LOCK.md)
- [Backups](docs/BACKUP.md), [SIEM forwarding](docs/FORWARDING.md), [SQL analytics](docs/SQL_ANALYTICS.md)
- [Changes](CHANGELOG.md)

## Good to know

- GT Edge Endpoint Manager collects from GT Edge apps. It doesn't pull from other systems, correlate events or raise alerts. If you later adopt a SIEM, it can forward to it, and the exports make it easy to bring your history along.
- Desktop apps never send prompts, replies, file contents, keys or passwords, and the server removes such fields if they ever appear.
- Each server is locked to the country where it is deployed, and bound to its host. This happens once, in the setup guide, and can never be changed. To run in another country, reinstall with a fresh database. Backups restore only into a server in the same country. See [DEPLOYMENT_LOCK.md](docs/DEPLOYMENT_LOCK.md).
- The country suggestion uses IP to Country Lite by [DB-IP](https://db-ip.com), licensed CC BY 4.0.
- Please keep a copy of your encryption key file somewhere safe and separate from the server. Your records can't be read without it.

We'd love to hear how it works for you.
