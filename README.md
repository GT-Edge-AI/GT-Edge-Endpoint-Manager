# GT Edge Log Server

Many teams need an audit trail for their AI traffic but don't have a SIEM, or can't justify what one costs. GT Edge Log Server is a small, self-hosted server that collects Logs, usage events and system information from your GT Edge Desktop apps and keeps them safe, searchable and ready for an auditor. It isn't trying to be a SIEM. It focuses on doing the audit-trail part well.

## What it does

- **Collects from GT Edge Desktop.** Each Desktop app can, if its user turns it on, send its Logs, model usage, access events and system details (CPU, GPU, memory, disk, OS, app version, Ollama and llama.cpp status) to your server. Apps push to the server; the server never reaches into your computers.
- **Keeps a tamper-evident record.** Every entry is linked to the one before it with a SHA-256 hash, and the database only accepts new entries. One click checks the whole history and shows whether anything was changed, inserted or removed.
- **Keeps what you need for as long as you need it.** Set a retention period in days, or put everything on legal hold. Older records leave a fingerprint behind, so the rest still checks out.
- **Makes audits easier.** Search and filter by device, time, level or text, then export to CSV or JSON. Every exported record carries its integrity hash, and every export carries a hash of the whole file. A small offline tool lets auditors check an export on their own.
- **Records who did what.** Issuing or revoking keys, signing in, changing retention, exporting and running integrity checks all land in an admin audit Log that is part of the same protected history.

## Security, built in

- **Encrypted in flight.** Desktop apps connect over HTTPS with TLS 1.3 or newer only. The server talks to its database over TLS 1.3 with full certificate checks.
- **Encrypted at rest.** Record contents are encrypted with AES-256-GCM before they reach the database, and the installer can place the database on an encrypted volume too.
- **A key for every app.** The server issues one API key per Desktop app. Keys are shown once, stored only as fingerprints, and can be renamed, rotated or revoked at any time.
- **Single sign-on.** Sign in to the web console with Google Workspace, Microsoft Entra ID, Okta or any OpenID Connect provider. Give auditors a read-only role.
- **Your server, your data.** Everything runs on hardware you control. Nothing is sent anywhere else.

## Getting started

You need a Linux server (Ubuntu 22.04+ or Debian 12+, 2 GB of memory and 10 GB of disk is plenty to start).

```bash
git clone https://github.com/GT-Edge-AI/GT-Edge-Log-Server.git
cd GT-Edge-Log-Server
sudo ./install.sh
```

The installer guides you through two choices:

1. **How your Desktop apps reach the server.** Use a Cloudflare hostname (the installer asks for your Cloudflare API token and sets up a secure tunnel, the DNS record and a TLS 1.3 minimum for you, with no open inbound ports), or use the server's IP address on your own network.
2. **Whether to put the database on an encrypted volume.**

It installs Docker, creates every secret and certificate, starts the server with PostgreSQL, and prints the address to open.

The installer ends by showing a super admin sign-in (once, on your terminal) and checking the whole installation. You can check it again any time with `sudo ./install.sh --validate`, and show a new super admin password with `sudo ./install.sh --reset-admin`.

Then:

1. Open the address and sign in as the super admin. Add the people who will manage the server under Settings, Users.
2. Go to **API keys** and issue a key for each Desktop app.
3. Connect GT Edge Desktop: in the console's **Connect Desktop** step, press **Create Desktop config** and send the file to the person (tell them the passphrase separately). In Desktop they choose **Import config** and it is set up in one click. You can still paste the address, an API key and the certificate fingerprint by hand.

For Google Workspace sign-in, run `sudo ./install.sh --configure-sso` (see [docs/SSO.md](docs/SSO.md)).

If you run the server in a virtual machine, set the VM's CPU type to **host** (Proxmox: Hardware, Processors, Type: host; KVM: host-passthrough). The embedded engine for streaming and archive reads needs the AVX2 CPU feature, which generic CPU types hide. The installer checks this first and tells you if it is missing.

## Documentation

- [Deploying and operating](docs/DEPLOY.md)
- [Security model and key management](docs/SECURITY.md)
- [Single sign-on](docs/SSO.md)
- [Ingest protocol](docs/PROTOCOL.md)
- [GT Edge Desktop settings](docs/DESKTOP_CLIENT.md)
- [Deployment country, host binding and backup watermarks](docs/DEPLOYMENT_LOCK.md)

## Good to know

- GT Edge Log Server collects from GT Edge apps. It doesn't pull from other systems, correlate events or raise alerts. If you later adopt a SIEM, the exports make it easy to bring your history along.
- Desktop apps never send prompts, replies, file contents, keys or passwords, and the server removes such fields if they ever appear.
- Each server is locked to the country where it is deployed, and bound to its host. This happens once, in the setup guide, and can never be changed. To run in another country, reinstall with a fresh database. Backups restore only into a server in the same country. See [DEPLOYMENT_LOCK.md](docs/DEPLOYMENT_LOCK.md).
- The country suggestion uses IP to Country Lite by [DB-IP](https://db-ip.com), licensed CC BY 4.0.
- Please keep a copy of your encryption key file somewhere safe and separate from the server. Your records can't be read without it.

We'd love to hear how it works for you.
