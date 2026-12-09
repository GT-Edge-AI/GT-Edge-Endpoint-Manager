# GT Edge Endpoint Manager change log

Called GT Log Server up to 0.6.4. Repository: https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager

Release notes are written for regulated environments. Each release states its scope, changes, security and audit impact, and known limitations. Pre-releases are internal and are not mirrored to the public repository.

## 0.6.7.5

### Scope

Tom, Dec 9 2026 10:02 AM: Content Configuration files. Build a Desktop app per customer, export its Content Configuration, and the Endpoint Manager pushes it to every assigned Desktop so menus, sub menus, features, settings and branding update with no work for users. See docs/CONTENT_CONFIG.md.

### Changes

- **Content tab** in the console: upload a Content Configuration file, upload new versions, assign it to all, a Group, a user or one Desktop (with exclusions), download any version, archive. Every Desktop is listed with the version it should have, the version it applied, its status, whether it is connected for instant updates, last seen and app version.
- **Instant push.** Managed Desktops hold one outbound connection (`GET /v1/content/stream`, server-sent events). Uploads, assignments and archives are announced to every connected Desktop straight away. Desktops that were offline pick up the current file at `GET /v1/content` when they connect. The server still never connects to a computer.
- **Signed, versioned, checked files** (`gtedge-content/1`). The server checks every field at upload (menus two levels deep, https links only, no secrets, safe SVG logos, 2 MB total), assigns the id and version and signs the file with the config signing key. Desktops apply only files signed by their own Endpoint Manager.
- **Per Desktop status** from `POST /v1/content/ack`: applied, failed, rolled back (kept last good), too old, cleared.
- **Branding fields** in the same file (product, short and assistant names, organization, company, copyright, support contact, colors, logo and dark logo), so Endpoint Manager branding for GT Edge Desktop, ASUS AI Desktop and the Chantilly app comes from one place.

### Security and audit impact

- Every upload, assignment, rename, archive, download and repush is in the admin audit log (`content.*`). A Desktop that could not apply a file is logged as `content.apply_failed` with its reason.
- Files never carry secrets: names and values that look like keys, tokens or passwords are refused.
- A content file can hide or show parts of the app; it never lifts a limit set by the endpoint profile.

### Compatibility

- Version `0.6.7.5`. Migration `027_content_config.sql` (new tables only). The Desktop side ships in the next GT Edge Desktop release (Content Configuration); older Desktops ignore it and keep their built in content.
## 0.6.7.4

### Scope

Tom, Dec 9 2026 9:54 AM: the Desktop config's "Valid for" becomes a license period with a start date and an end date, plus "Enforce hard stop" and "Give a 30 day grace period".

### Changes

- **Start date and end date instead of "Valid for".** Create Desktop config now asks for the start date (today by default) and the end date of the Desktop's license period. The config can be imported once until the end date.
- **Enforce hard stop and Give a 30 day grace period.** With hard stop on, the Desktop does a final log push at the end of the period and then stops working. With the grace period, that happens 30 days after the end date. The Desktop uses its own clock when it is offline or cannot reach the Endpoint Manager (GT Edge Desktop 4.3.77 and later).
- **Signed and kept up to date.** The period is signed with the server's Desktop config signing key and delivered in the config file, at enrollment, in every log push answer, on profile sync and on ping. "Change dates" in the console updates it for a connected Desktop on its next push. A rotated API key keeps it.
- **Existing configs keep working.** Migration 026 turns each existing config into start = the day it was made and end = the day it expired, with hard stop off. Callers that still send `days` or `hours` get the same period.

### Security and audit impact

- New audited event `desktop_config.period`. `desktop_config.create` now records the period. Only admins can create configs or change dates. The Desktop verifies the period with the key it trusted at import, so a changed period is refused.

### Compatibility

- Version `0.6.7.4`. One migration (026, additive). Desktop apps older than 4.3.77 import the new configs as before and ignore the period. Format: docs/DESKTOP_CONFIG.md section 8.

## 0.6.7.3

### Scope

Found when an Endpoint Manager 0.6.5 installer was run over an existing 0.6.6 installation: the server stopped with "TAMPERING DETECTED: 0 changed, 0 missing, 12 added file(s)".

### Changes

- **Old code files no longer survive a reinstall.** Copying server files into an installation folder now empties the code folders (src, public, migrations, scripts, client, deploy, release) first, so exactly the files of the release remain. Before, files that the older release did not have (12 of them from 0.6.6) stayed in place and the signed file list correctly flagged them as added. `--upgrade` already did this; the plain install and migration paths and the one-line install now do too. Settings, secrets, certificates, Desktop configs and data are not touched.
- **If you hit this on 0.6.5 or 0.6.6:** `git clone` the repository to a new folder and run `sudo ./install-gt-edge-endpoint-manager.sh --upgrade`.

### Security and audit impact

- None beyond the above. The integrity check itself is unchanged: it still refuses to run with any changed, missing or extra file.

### Compatibility

- Version `0.6.7.3`. Upgrade with `endpoint-manager` (Upgrade) or `--upgrade`. No migrations.

## 0.6.7.2

### Scope

Fixes found while testing 0.6.7.1 on a real Docker host.

### Changes

- **One-line install from a release URL installs that release.** The installer on its own (the `curl -fsSLO .../<tag>/install-gt-edge-endpoint-manager.sh` one-liner) downloaded the newest code on `main` whatever release URL it came from. It now downloads its own release (tag `v<version>`) and falls back to `main` with a warning only if that tag is missing. The `main` URL one-liner and the `endpoint-manager` menu (which always downloaded the chosen tag) are unchanged.
- **`endpoint-manager wipe` hint.** The `--confirm` phrase it suggests now uses the same host name as the installer (`OBS_HOST_LABEL` when set).

### Security and audit impact

- None beyond the above. No server, API, database or Desktop protocol change.

### Compatibility

- Version `0.6.7.2`. Upgrade with `endpoint-manager` (Upgrade) or `--upgrade`. No migrations.

## 0.6.7.1

### Scope

Operator workflow on the server: after the usual one-line SSH install, the admin types `endpoint-manager` for a guided menu (new install, upgrade with a choice of version, full wipe, validate with a new super admin password, add a user).

### Changes

- **`endpoint-manager` command.** The installer adds `/usr/local/bin/endpoint-manager` (`deploy/endpoint-manager`). It asks for sudo by itself, shows what is installed and opens a numbered menu titled "What would you like to do?": 1 New install, 2 Upgrade, 3 Full installation wipe (not recoverable), 4 Validate the installation and generate a new super admin password, 5 Add a user, 6 Quit. It works over plain SSH, returns to the menu after each choice, and asks which installation when there are several.
- **Upgrade with a version choice.** Upgrade lists the installed version and the newer published releases on GitHub (drafts and pre-releases are left out; repository tags are used if the API cannot be read). The chosen release is downloaded to a temporary folder, removed afterwards, and its own installer upgrades in place with the existing safety steps (database dump, code copy, automatic roll back). Older versions are not offered because database changes only go forward.
- **New install** lists the releases to choose from; with an installation already present it asks, then installs side by side.
- **Full installation wipe** needs the typed phrase `NUCLEAR WIPE <host>`, removes containers, data, keys, settings and the service, and leaves `endpoint-manager` in place for a new install. A last safety dump is still written to `/var/backups/gt-edge-em` (root only).
- **Add a user** asks full name, email and role (admin, auditor, security). The installer's own `--add-user` prompt now also asks for the name.
- **Script options** without the menu: `endpoint-manager versions | status | install [--version X] | upgrade --version X|latest --yes | validate [--email E] | check | add-user --email E --role R [--name N] | wipe --confirm "NUCLEAR WIPE <host>"`, each with `--dir` for a chosen installation.
- **Installer menu.** Running the installer on a host that already has an installation shows the same six choices. Desktop config files, Google Workspace sign-in and the Postgres connector moved from the menu's "Other" entry to their flags only.

### Security and audit impact

- Super admin and user passwords are shown once on the terminal and never written to a log (unchanged installer behaviour; with no terminal they go to a root-only file as before).
- Releases are downloaded over HTTPS from the public repository; the installed server checks the signed release manifest at start, as in 0.6.5 and later. `deploy/endpoint-manager` is covered by the manifest.
- No server, API, database or Desktop protocol change.

### Compatibility

- Version `0.6.7.1`. Upgrade with `endpoint-manager` (once installed), the installer menu (Upgrade) or `--upgrade`. No migrations.
- All existing installer flags keep working.

### Known limitations

- Downgrades are not offered (forward-only database changes); use the pre-upgrade safety copy to go back.
- New install and Upgrade from the menu use published releases 0.6.6 and later.

## 0.6.7

### Scope

Visibility and control for managed fleets: a Metrics page, host hardware and telemetry, WAN IP history and EU mode screens, a Web activity view, the full set of GT Edge Desktop SIEM connectors on their own page, a model and provider allow list, config push with per-host encrypted provider keys, an "Ask the logs" chatbot, and a read-only Postgres connector for reporting tools.

### Changes

- **Metrics page.** Traffic over time (turns, web views, events, logs, active users) by hour, day, week or a custom range, with top users, devices, models and sites, user and device filters and a 10 second refresh. Counts only, never text.
- **Host hardware and telemetry.** Make and model, serial, temperatures and disk use in the connected-hosts table and host detail (`host_inventory`, `telemetry` from Desktop).
- **WAN IP history and EU mode.** Each host's public IP history (as seen by the server and as reported), country-mode change events, and a "Moved to EU mode" badge when a host has switched to EU data mode and needs an EU Endpoint Manager. US servers reject EU-mode data and show the rejections. Region and `isEu` are in signed configs. Contract: EU_MODE_CONTRACT.md.
- **Web activity.** A Web activity tab for `web_resource_view` events with filters (text, user, site, device, from, to), 10 second refresh and CSV export.
- **SIEM connectors page.** A top-level "SIEM connectors" tab with the same ten connectors as GT Edge Desktop and their official logos: Splunk, Datadog, Sumo Logic, IBM QRadar, Elastic, Microsoft Sentinel, Google SecOps (Chronicle), CrowdStrike Falcon LogScale, syslog and webhook. New in this release: Microsoft Sentinel (Logs Ingestion API through an Entra app and a DCR, with the Desktop's columns so one table holds both), Google SecOps (service account, unstructured log entries) and CrowdStrike Falcon LogScale (HEC ingest), with the same payloads as Desktop. Each connector has on/off, test send, record-type filter, batching, retry with back-off, delivery status, encrypted and masked credentials, and an audit entry for every change.
- **Allow list.** Approved model families or exact models and approved inference providers, set per endpoint profile (or per Desktop config without a profile) and delivered in the signed profile, config and enrollment answer. Off and empty by default: nothing is restricted until an admin turns it on, and there is no built-in list. Chinese-origin model families cannot be approved. Docs: docs/ALLOWLIST.md.
- **Config push.** Approved inference endpoints, agent templates and provider API keys sent to Desktop hosts on check-in, assigned to all hosts, users, hosts or groups with excludes. Hosts register an X25519 key; provider keys are encrypted at rest, masked, never returned or logged, and delivered only wrapped to that host's key (X25519 + HKDF-SHA256 + AES-256-GCM, bound to host, key, version and provider). Rotate and revoke, with revoked keys listed until the host confirms removal. The push is signed with the config signing key and gated by the host's allow list; skipped items show the reason. Docs: docs/CONFIG_PUSH.md.
- **Ask the logs.** A chatbot for auditors and admins that answers questions about the records. The model never writes SQL: it can only call three fixed read-only lookups (search records, count records, list devices) with whitelisted fields, at most 50 rows per lookup and 200 per question; conversation text is never given to it. Answers cite row ids, unverified citations are flagged, and every question and lookup is in the admin audit log. Providers: external (any OpenAI-compatible API, encrypted key), on your network (Ollama or OpenAI-compatible, with test connection and model list) or on this server. The console states where the data goes. No default limits. Docs: docs/ASK_THE_LOGS.md.
- **Postgres connector.** Read-only database roles for Power BI, Tableau, Metabase, Grafana or Excel, limited to curated reporting views (records, conversations, events, web activity, metrics, logs, admin audit, hosts, host IP history; no encrypted contents, no sign-in, key or settings tables). The connection string is shown once; rotate and revoke; turning the connector off locks every role and closes its sessions. Installer option `--postgres-connector` (or the menu) exposes Postgres with TLS 1.3, SCRAM-SHA-256 and an optional source-IP allow list. Off until enabled. Docs: docs/POSTGRES_CONNECTOR.md.

### Security and audit impact

- New audit kinds: `allowlist.update`, `endpoint.*`, `template.*`, `provider_key.*` (create, rotate, update, revoke, purge, deliver), `assignment.update`, `group.*`, `host_key.register`, `push.keys_removed`, `logchat.config`, `logchat.test`, `logchat.ask`, `logchat.query`, `pg_connector.*`. Secrets (provider keys, model API keys, connector passwords, SIEM credentials) are never written to the audit log, logs or exports.
- Provider keys and the chatbot key are encrypted with the server master key. Connector role passwords are stored only as SCRAM verifiers generated in the server.
- "Ask the logs" with an external provider sends questions and looked-up rows (never conversation text) to that provider; the console says so.

### Compatibility

- Version `0.6.7`. Upgrade with the installer menu (Upgrade) or `--upgrade`. Migrations 015 to 020 run automatically.
- `/v1/profile` is unchanged for hosts with nothing pushed. With config push, the answer adds `push` and `pushSignature` and the ETag becomes `"<profile version>.<push version>"`.
- Desktop support for the allow list, config push and EU mode ships in GT Edge Desktop; older Desktop builds ignore the new fields.

### Known limitations

- Ask the logs and the Metrics page read local storage only; records already archived to object storage are not included yet.
- Config push and the allow list were tested against the contracts with a simulated host, not a released Desktop build.
- The SIEM connectors were tested against local mock receivers, not live vendor accounts.

## 0.6.6.1

### Scope

Patch for the Conversations and Records screens: compact rows (Tom, 12:45 AM), and a drag bar to see a whole prompt and response.

### Changes

- **Compact rows.** Prompt and response are cut to two lines with an ellipsis and get most of the table width. The time stays on one line, row padding is tighter, long user, device and thread ids are shortened with the full id in a tooltip, and a turn without a signed-in user shows "(device)" instead of repeating the device id. Records: the time is on one line, the device id is shortened, and messages are cut to two lines (click a row for the full record, as before).
- **Drag bar.** Each conversation row has a bar along its bottom edge. Drag it down (mouse or touch) to grow the row until the whole prompt and response show; double-click it to switch between full and compact. Keyboard: Tab to the bar, Up and Down arrows by 40 px, Enter or Space toggles, Home compact, End full. The height is kept while the page is open, also across the 10 second auto-refresh.
- The opened record still shows the full text. Table cells hold up to 20,000 characters per field.

### Security and audit impact

- None. No server, API or database change.

### Compatibility

- Version number `0.6.6.1`. Upgrade with the installer menu (Upgrade) or `--upgrade`.

## 0.6.6

### Scope

The installer finds an existing installation and asks what to do. New: required and locked conversation sending in signed configs and profiles, the model response shown and exported next to the prompt, and a console that refreshes itself every 10 seconds.

### Changes

- **Installer menu.** When an existing GT Edge Endpoint Manager, an old GT Log Server (`/opt/gt-log`, `/opt/gt-obs`) or leftovers are found, the installer lists them and offers: 1 new install (side by side, own folder, stack, port and database volume, nothing overwritten), 2 upgrade (keeps data, backup first, rollback if the new version is not healthy, migrates GT Log Server), 3 nuclear wipe (backup first, typed phrase `NUCLEAR WIPE <host>`, then clean install), 4 validate and new super admin password (shown once; creates the admin when none exists). Non-interactive flags: `--new-install`, `--upgrade`, `--wipe [--confirm ...] [--no-reinstall]`, `--validate-and-reset-admin`; `--validate`, `--reset-admin`, `--add-user`, `--desktop-config`, `--configure-sso`, `--migrate` work as before. An unattended run with an existing install and no flag stops and prints the flags.
- **Super admin on upgrade and migration.** If no active super admin with a password exists afterwards, one is created automatically and its password shown once. Databases from before 0.6.2 end with an active super admin and `--validate` passing.
- **Required and locked sending.** `send: { required, locked }` in signed `.gtlogcfg` files, enrollment answers and endpoint profiles. `required` forces telemetry and conversations on and locks the send toggle, server, key, fingerprint, "what to send" toggles and levels in Desktop. Console checkbox "Require conversations be sent" (Desktop config and endpoint profile), CLI `desktop-config --require-send`. Old configs and profiles stay valid (no `send` means not required, not locked). Schema: docs/DESKTOP_CONFIG.md section 4.1.
- **Response stored and shown.** The Conversations table has a Response column, the opened thread shows the response, search covers prompt and response, and the CSV export has plain `prompt` and `response` columns. Turns sent without a response are accepted and shown as "none recorded". (GT Edge Desktop already sends `modelResponse` with the prompt; the server stored it, but the table and CSV did not show it.)
- **Auto-refresh.** Conversations and Records refresh every 10 seconds by adding new rows on top; filters, search text, scroll position, older rows and opened records are kept. It waits while typing in search or while a record is open, and has a visible "Auto-refresh 10s" indicator with a Pause toggle (remembered in the browser). A text search is a snapshot until Search is pressed again.
- **Big offline backlogs.** The Desktop queue grows from 20,000 to 1,000,000 items (Desktop 4.3.72). `/v1/ingest` copes with a flush of 500 batches of 2,000: at most 8 batches are written at once (`OBS_MAX_INGEST_INFLIGHT`), the others and rate-limited requests get `429` with a `Retry-After` header (and `retryAfterSeconds` in the body) that the Desktop back-off honours; resent batches are de-duplicated. Measured about 17,000 items per second on the build machine (24,000 items in 1.4 s, hash chain verified afterwards). Limits unchanged: 5,000 items and 5 MB per request, 600 requests per key per minute.
- **Offline backlog on the hosts table.** Desktop hosts report `device.backlog` (`count`, `drainRateEps`, `etaSeconds`, `growing`; also on an empty heartbeat push). The latest report is stored per host (migration `013_host_backlog.sql`) and shown in a Backlog column and the host detail: `Clear`, `Backlog 412,000 events, clearing in ~38 min`, `growing` or `not draining`; n/a when never reported. When growing, the ETA is always empty. History comes from the ordinary metrics `backlog_count`, `drain_rate_eps` and `backlog_eta_seconds`.
- **Branding.** GT Edge AI logo in the console header (on a white rounded tile, also in the dark theme), the login page and the favicon (ico, 32, 192, 512 and Apple touch icon). Buttons, focus ring and links use the console's own status green (`#11744a` light, `#3fcf95` dark) with hover and pressed shades; text contrast on buttons is 5.8:1 or better.
- Fixed: the installer copied no source files during an upgrade when run from another folder.

### Security and audit impact

- Wipe and upgrade take a database dump and a settings archive first; a wipe stops if the backup fails.
- Reading conversation text by auto-refresh is audited the same way as other reads, and only newly shown turns are logged.
- Migration `012_send_lock.sql` adds one nullable column. No data is rewritten.

### Compatibility

- Paired Desktop apps, API keys and the `/v1` API are unchanged. Configs made before 0.6.6 work.

### Known limitations

- Desktop enforcement of `send` locks is a GT Edge Desktop change (4.3.72). Until then Desktop ignores `send`.
- Fixed responses already missing from stored turns cannot be added: the record chain is append-only.

## 0.6.5

### Scope

GT Log Server is renamed **GT Edge Endpoint Manager**, a clean rename with one set of names, and becomes the configuration tool for GT Edge Desktop endpoints (endpoint profiles). Also new: tamper hardening with a signed release manifest, a console that works on phones, a macOS installer, and a one-time migration for GT Log Server installations. The repository is now [GT-Edge-AI/GT-Edge-Endpoint-Manager](https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager).

### Changes

- **Endpoint profiles** (console, Endpoints). A profile sets the models a Desktop app may use (Desktop's own catalog; Chinese model families are never offered and are refused), engines (llama.cpp, Ollama, external providers), the data mode (this server's locked mode or stricter), inference providers (no China-based providers) or FedRAMP services (US Military), logging level, update channel (stable, beta, pinned), features, limits and whether users can change the settings. Each version is signed with the server's Ed25519 config signing key and reaches Desktop in the Desktop config file, at enrollment and on every sync (`GET /v1/profile`, with `If-None-Match`). Devices are assigned under API keys; the console shows which version each device has. Format: docs/ENDPOINT_PROFILES.md.
- **Rename.** Installer `install-gt-edge-endpoint-manager.sh` (no `install.sh` wrapper), folder `/opt/gt-edge-em`, service `gt-edge-endpoint-manager.service`, admin command `sudo gt-edge-em`, Compose project `gt-edge-em`, image `gt-edge-endpoint-manager:local`, `/v1/info` product `GT Edge Endpoint Manager` (id `gt-edge-endpoint-manager`, no `formerNames`), SIEM names (`gtedge_em`, `X-GTEdge-EM-*`), Desktop config file names `GT-Edge-EM-<label>.gtlogcfg`.
- **Migration** (`--migrate`): a GT Log Server installation in `/opt/gt-log` (or `/opt/gt-obs`) is found and moved once: database dump first, old service stopped, secrets, certificates, Desktop configs and settings moved, the same database volume reused, the Deployment country lock and host binding kept, old service and image removed, the old folder kept without secrets. If the new service is not healthy, everything is put back. docs/MIGRATION.md.
- **Tamper hardening.** Signed release manifest (SHA-256 of every code file, Ed25519 by the GT Edge release key whose private key is never on a server), checked at start and every 5 minutes. On a mismatch the server refuses to start (`OBS_TAMPER_MODE=refuse`, default) or runs in read-only alert mode (`readonly`); found while running, it switches to read-only alert mode. Installed code read-only and immutable (`chattr +i`); app container read-only, unprivileged, no capabilities, `no-new-privileges`; hardened systemd unit (`ProtectSystem=strict`, `NoNewPrivileges` and more). `--validate` checks all of it. docs/TAMPER.md.
- **macOS installer** (Apple Silicon and Intel): Homebrew tools, Docker Desktop, OrbStack or Colima, AVX2 check on Intel only, launchd instead of systemd, FileVault instead of LUKS, host binding to the hardware `IOPlatformUUID`. docs/MACOS.md.
- **Mobile console.** Every page works at 360 to 420 px: a Menu button for the sections, tables shown as cards, 44 px touch targets, 16 px form text, one-column forms; WCAG AA contrast in light and dark.
- Fixed: the installer's menu never appeared on a second run.

### Security and audit impact

- New audit entries: `profile.create`, `profile.update` (before and after), `profile.archive`, `profile.assign`, `integrity.verified`, `integrity.unsigned`, `integrity.tampered`, `install.migrate`.
- Every ingest answer carries `serverIntegrity` and `profileVersion`, so Desktop can stop sending when the server reports tampering and sync a new profile.
- Read-only alert mode accepts no data and no changes (423; ingest 503) until the server is reinstalled from a signed release.

### Compatibility

- Paired Desktop apps keep working (same address, API keys, certificate and `/v1` API). Desktop config files keep the v1 format identifiers (`gtlogcfg`, read by Desktop 4.3.65+).
- Kept on purpose: `OBS_` settings, `gtobs_` keys, the `obs` database, and the identifiers inside signed deployment locks, watermarks and host IDs, so existing locks and backups stay valid.
- SIEM receivers that match the old names (`gtlog`, `X-GTLog-*`, `gt-log-server`) need updating; saved destination settings keep their values.
- The console theme choice is stored under a new name; choose it once more.

### Known limitations

- Someone with root on the host can still remove the protections on purpose; see docs/TAMPER.md.
- Desktop enforcement of endpoint profiles and `serverIntegrity` is a GT Edge Desktop change (held FR).

## 0.6.4

### Scope

The server is locked to the country where it is deployed, and to the matching GT Edge Desktop data mode. The lock binds it to its host, and backups are watermarked by country. Also new: light and dark mode for the console, which opens in light mode.

### Changes

1. **Deployment country.** A new first step in the setup guide, also under Settings, Deployment country.
   - The server suggests a country from its public IP address.
   - The sysadmin confirms where the server is located ("Server is located in"), then the country and data mode it is locked to ("Lock to").
   - The sysadmin types the country name to confirm.
   - Data modes mirror GT Edge Desktop `src/lib/regions.js`: US Business, US Military (FedRAMP, United States only), Canada, Latin America & Caribbean, EU / EEA, Middle East & North Africa, Sub-Saharan Africa, India & South Asia, East Asia, Southeast Asia, Australia & New Zealand, Regional / Other and Private Mode.
   - Countries come from ISO 3166-1. The country to mode mapping comes from the World Bank regions, plus the EU, EEA and UK lists (`scripts/build-countries.py`, `src/geo/countries.json`).
2. **Never changed.** The lock is written once.
   - The API answers 409 to any further write.
   - The database refuses UPDATE, DELETE and TRUNCATE on `deployment_lock` (migration `009_deployment_lock.sql`).
   - There is no reset, even for the super admin. Changing country means reinstalling with a fresh database.
   - The lock is audited as `deployment.lock`.
3. **Country suggestion.** The lookup is offline, with IP to Country Lite by DB-IP (CC BY 4.0), downloaded at image build time (`scripts/fetch-dbip.js`).
   - The public address comes from `OBS_SERVER_PUBLIC_IP` or `OBS_PUBLIC_URL`.
   - Failing those, one optional Cloudflare (US) request of at most 3 seconds finds it. `OBS_GEOIP_ONLINE=off` turns it off.
   - Without a suggestion the sysadmin picks the country.
4. **Host binding.** The lock records a SHA-256 of the host ID and is signed with the server's Ed25519 key.
   - With Docker the host ID is the host's `/etc/machine-id`, mounted read-only. Outside Docker it is the product UUID when readable, otherwise the machine ID.
   - On every start the server checks it and refuses to run on another host.
   - The installer makes sure the host has a machine ID.
5. **Backup watermarks.** Every backup carries a signed watermark inside its encryption: origin country, data mode, server ID, host ID and time.
   - A watermarked backup restores only into a server locked to the same country. On a fresh install, `gt-log restore <backup> --lock-country <code> --confirm "<name>"` locks it first and binds it to its own host.
   - Every backup and every restore attempt is audited, refused attempts included.
   - Backups without a watermark restore only into an unlocked server.
6. **Shown everywhere.** The lock appears in Settings, in the overview status, in `--validate`, at `GET /v1/info` (`deployment`, country and mode only, without the host ID) and in Desktop config files (`deployment`).
   - New commands: `gt-log deployment [--suggest]` and `gt-log lock-deployment <code> [mode] --confirm "<name>"`.
7. **Light and dark mode.** Light (the default), Dark and System. System follows the computer's setting, but only when someone picks it.
   - All console colours are CSS variables. Text, tables, badges, buttons, fields and code blocks meet WCAG 2.1 AA contrast (4.5:1 or better) in both themes.
   - The toggle sits in the header and on the sign-in screens, and the choice is kept in that browser (`localStorage`).
   - `public/theme.js` loads in the page head, so the first paint already uses the right theme. The Content Security Policy is unchanged.
8. **Layout fixes from the screenshot pass.**
   - Buttons and badges stay on one line, and long values wrap without breaking words.
   - The "What to send" checkboxes line up with their labels.
   - Status lists stack on narrow screens, and keyboard focus has a visible outline.
9. Package and installer version 0.6.4. New tests `test/deployment.test.js` and `test/theme.test.js`. New doc [docs/DEPLOYMENT_LOCK.md](docs/DEPLOYMENT_LOCK.md).

### Security and audit impact

- **Locking and restores.** The lock, host mismatches, backups and every restore attempt are audited. A refused restore on a fresh database is held in `pending_audit` and written to the chain after the next successful restore.
- **Network.** The only new outbound connection is the optional Cloudflare lookup, which can be switched off.
- **Public information.** `/v1/info` now shows the country and data mode, but never the host ID.

### Known limitations

- **Not copy protection.** This is policy enforcement with an audit trail. Someone with root on the host can change the code or the database.
- **Cloned VMs.** A cloned VM keeps the machine ID of its source. Give clones a new one before installing.

## 0.6.3

### Scope

Simpler admin and Desktop workflows with the same security: encrypted, signed Desktop config files with one-time enrollment, the certificate fingerprint everywhere it is needed, a shorter first-run guide, and Google Workspace sign-in set up from the installer with admin approval of new people.

### Changes

1. **Certificate fingerprint.** The HTTPS certificate's SHA-256 fingerprint, subject and expiry are shown in the console (Connect Desktop), in the installer's final summary and in `--validate`, and are returned by `GET /v1/info` (`tls_sha256`, `tls_subject`, `tls_expires`). A certificate fingerprint is public information.
2. **Create Desktop config.** New in Connect Desktop and Settings, API keys, and as `sudo ./install.sh --desktop-config` (`gt-log desktop-config` in the container). The file carries the ingest address, the host to approve for US Business, the certificate fingerprint, what to send, and a one-time enrollment code, never an API key. Encryption: scrypt (N=2^17, r=8, p=1) and AES-256-GCM with a passphrase the admin types or generates (24 characters, shown once). Signature: Ed25519 with a server signing key created on first use (private key stored encrypted with the server master key; key id at `GET /v1/info` as `config_signing_key`). Exact format: [docs/DESKTOP_CONFIG.md](docs/DESKTOP_CONFIG.md).
3. **Enrollment.** New `POST /v1/enroll`: exchanges the code for a device API key once. Codes are stored only as SHA-256 hashes, expire, can be revoked before use, and are rate limited (10 failed attempts per minute per address). Create, enroll, failed enroll and revoke are audited, without the code, the passphrase or the key.
4. **First run.** The setup guide now starts with two short steps, People and Connect Desktop; storage, streaming, encryption, backups and single sign-on are marked optional. The separate admin-account step is gone when you sign in as the super admin the installer created (it stays for setup-token sign-ins). The first sign-in still asks the super admin to choose a new password.
5. **Google Workspace sign-in from the installer.** `sudo ./install.sh --configure-sso` (also in the menu) asks for the host name (Google does not accept IP addresses), the Google OAuth client ID and secret and the allowed domain, creates a self-signed certificate that covers the host name and keeps the IP (or uses yours), prints the exact redirect URI `https://<host>:8088/auth/oidc/callback`, and restarts the server. Settings go to `secrets/sso.env` and the secret to `secrets/oidc_client_secret` (root-only directory), and are kept when the installer is run again. Nothing is created at Google.
6. **Admin approval for single sign-on.** New domain role `approval` (the default from `--configure-sso`; also `OBS_OIDC_DOMAIN_ROLE`): a person from the allowed domain who is not a user yet is added as "waiting for approval" on their first sign-in and told so; an admin chooses the role and presses Approve in Settings, Users and roles (or `gt-log enable-user`). The super admin password and the setup token stay as break-glass sign-ins.
7. Package and installer version 0.6.3. New migration `008_desktop_config.sql`, new test `test/desktopconfig.test.js`, installer tests extended.

### Security and audit impact

No API key ever travels in a config file. Enrollment codes are single use, short lived, hashed at rest and audited. Config files are authenticated (AES-GCM) and signed (Ed25519), and Desktop must still compare the live certificate with the fingerprint in the file. Single sign-on admits nobody new without an admin's approval.

## 0.6.2

### Scope

Installer fix: a working server was reported as "did not become healthy".

### Changes

1. **Cause.** The installer's health wait ran `wget http://127.0.0.1:8088/healthz` inside the app container. The image has no `wget`, and in IP / LAN mode the server speaks HTTPS (TLS 1.3, self-signed), so plain http could not have worked either. The container's own Docker HEALTHCHECK made the same plain-http mistake, so `docker ps` showed the app as unhealthy. The probe's error was also hidden, so the installer printed no reason. The server itself was starting correctly.
2. **New probe.** `scripts/healthcheck.js` runs inside the container, uses https when the server serves TLS directly and http behind the Cloudflare Tunnel, does not verify the certificate (it only talks to itself on 127.0.0.1) and prints what it found. The Dockerfile HEALTHCHECK and `install.sh` both use it.
3. **Installer wait.** Up to 5 minutes (was 3), stops early if the app container is not running, and tries `curl -k` from the host as a second opinion before giving up.
4. **Failure output.** The probe's actual error, the container status and the last log lines are printed, with the one-line check `curl -k https://127.0.0.1:8088/healthz`.
5. **`sudo ./install.sh --validate`** (also a menu choice when the installer is run again interactively) checks the whole installation and prints PASS, FAIL or NOTE per item: containers running, database reachable, server healthy and connected to its database, HTTPS (TLS 1.3, `-k`) health on the real address, the ingest endpoint answering (401 without a key), the HTTPS and database certificates (and expiry), the ufw port, the encrypted volume, secret files, a super admin existing, and the audit hash chain. It exits 1 when anything fails, can be rerun at any time, prints no secrets, and runs automatically at the end of every install.
6. **Super admin login.** At the end of an install the installer creates a super admin (role `admin`: manages the server, users, keys and settings) with a generated 24-character password. The password is shown once, on the installer's terminal only (written to `/dev/tty`, so it is not in a redirected log); the database stores only a scrypt hash, and the password is never written to the audit trail or `.env`. With no terminal (unattended) it goes to a root-only `0600` file and its name is printed. The first sign-in asks for a new password. `sudo ./install.sh --reset-admin [email]` shows a new one. The setup-token sign-in stays as break-glass.
7. **Users.** The web console's Settings already let an admin add, list, disable, re-enable and reset users with the roles `admin`, `auditor` and `security`. New command line fallback: `sudo ./install.sh --add-user <email> <role> [name]`, and in the app container `gt-log add-user | list-users | reset-password | disable-user | enable-user | ensure-admin`. Passwords are hashed with scrypt (memory-hard, as strong as argon2 or bcrypt for this use); temporary passwords are 24 characters (were 16) and must be changed at first sign-in.
8. Package and installer version 0.6.2. New tests `test/health.test.js` and `test/validate.test.js`.

### Security and audit impact

None. The probe only connects to the server on its own loopback address.

## 0.6.1

### Scope

Installer fix for virtual machines whose CPU type hides AVX2.

### Changes

1. **Cause.** The 0.6.0 image build stopped with exit code 132 (illegal instruction) at the DuckDB extension download step. That step loaded the native DuckDB library only to ask it for its version and platform, and the library needs the AVX2 CPU feature, which generic VM CPU types (for example Proxmox kvm64) do not report. Reproduced and confirmed: DuckDB 2.0.1 stops with an illegal instruction on a CPU model without AVX2 and runs on Haswell and newer.
2. **Installer checks the CPU first.** `install.sh` now tells you before anything is installed when AVX2 is missing, how to fix it (VM CPU type `host`), and offers `--allow-no-avx2` (or `OBS_ALLOW_NO_AVX2=yes`) to install anyway with streaming to object storage turned off.
3. **The build no longer loads DuckDB.** `scripts/fetch-duckdb-extensions.js` reads the DuckDB version from the installed package and the platform from the CPU architecture, and with `--soft` (used by the Dockerfile) a failed download warns instead of failing the build.
4. **The server cannot be crashed by the CPU.** Streaming and archive reads check for AVX2 before loading DuckDB and report a plain error instead of terminating the process. Everything else keeps working.
5. Package and installer version 0.6.1. New test `test/cpu.test.js`.

### Security and audit impact

None. No change to what is stored, encrypted or sent.

## 0.6.0 (pre-release, internal)

### Scope

Adds forwarding of the audit trail to existing SIEM and log-collection tools: Splunk (HTTP Event Collector), Datadog Logs, Sumo Logic (HTTP source), IBM QRadar (syslog over TLS with LEEF 2.0), Elastic (Elasticsearch `_bulk`, ECS), generic syslog (RFC 5424 over TLS) and a generic HTTPS webhook. Forwarding is configured entirely in the web console and every destination is off until an administrator turns it on. Ingest, storage, the hash chain, the archive, backups and the Desktop protocol are unchanged. This pre-release is intended for internal evaluation.

### Changes

1. **Destinations.** Settings, Log forwarding (SIEM) shows one tile per destination with the provider's logo, its state (off, on, failing), the number of records waiting and the time of the last delivery. Each destination has its own settings panel with a **Test** button that sends one marked test event using the values in the form, without saving them.
2. **Record types.** Per destination, the administrator chooses what is sent: server audit trail, AI conversations (metadata), events, API calls and network activity, application logs (from a minimum level), metrics and system snapshots. Metrics and system snapshots are not selected by default.
3. **Conversation text.** Prompts and responses are excluded unless an administrator turns on the per-destination opt-in and confirms it. Without the opt-in a destination receives the same view as the security role. With it, the stored (already redacted) text is sent after the server's redaction rules are applied again, limited to 32 KB per field.
4. **Event format.** Each event is the stored record with its id, sequence number and chain hashes, so that a SIEM can remove duplicates and an auditor can match it to the tamper-evident trail. Formats per destination follow the GT Edge Desktop forwarders (Desktop 4.3.42 and later): HEC JSON, Datadog intake v2, Sumo Logic NDJSON, LEEF 2.0 in RFC 5424, ECS documents with the record id as document id, RFC 5424 with structured data, and HMAC-SHA256-signed JSON batches.
5. **Reliable delivery.** Each destination keeps its own cursor in the database, which advances only after the destination has accepted a batch (at least once). Failed batches are retried with exponential backoff (5 seconds to 15 minutes, with jitter). The backlog, last delivery, last error and next attempt are shown in the console. **Send now** retries at once; **Skip waiting records** moves the cursor to the newest record. Local retention does not remove records that an enabled destination has not received.
6. **API.** `GET /api/forwarding` (all roles, without credentials), `PUT /api/forwarding/{id}`, `POST /api/forwarding/{id}/test`, `POST /api/forwarding/{id}/retry`, `POST /api/forwarding/{id}/skip-backlog` (admin). No existing endpoint changed.
7. **Database.** Migration `007_forwarding.sql` adds the `forward_destinations` table. No existing table changes.
8. **Configuration.** `OBS_FORWARDING=false` switches the feature off for the whole server; `OBS_FORWARDING_INTERVAL_SECONDS` (default 5) sets the sending interval. Both are optional.
9. **Logos.** Provider logos are bundled with the web console (`public/logos/`) and are never loaded from other sites: Splunk, Datadog, Sumo Logic and Elastic from Simple Icons 16.39.0, and the IBM 8-bar logo for IBM QRadar from Wikimedia Commons. Syslog and webhook use generic icons. Sources and trademark notes are in `public/logos/README.md`.
10. **Documentation.** New [docs/FORWARDING.md](docs/FORWARDING.md); SECURITY, DEPLOY, README and `.env.example` updated. Package and installer version 0.6.0.

### Security and audit impact

- **TLS only.** HTTPS and syslog over TLS. Plain HTTP and plain TCP or UDP syslog are not available. Server certificates are always verified, and verification cannot be switched off. An additional CA certificate can be supplied for a destination with a private CA. TLS 1.2 is the minimum, and TLS 1.3 can be required per destination.
- **Credentials.** Destination credentials (HEC token, Datadog API key, Sumo Logic source address, Elastic API key, webhook authorization header and signing secret) are encrypted with the server master key (AES-256-GCM). They are never returned by the API, never written to the server log and never written to the audit log. Error messages returned by a destination are cleaned of credentials before they are stored, shown, logged or audited.
- **Audit trail.** Configuration changes, content opt-in and opt-out, tests, the start of a delivery failure, an hourly reminder while it lasts, recovery and skipped backlogs are recorded as audit records in the hash chain. Changes record old and new values of plain settings and only the names of changed credentials.
- **Access.** Only administrators can change destinations, run tests or skip a backlog. Auditors and security staff can view the forwarding status.
- **Outbound connections.** The server now connects to the log destinations that an administrator turns on. It still never connects to Desktop endpoints.
- **Integrity.** The hash chain and the integrity check are unchanged. Records forwarded to a destination are copies; GT Log Server remains the system of record.

### Known limitations

- **Delivery guarantee.** Delivery is at least once, not exactly once: a SIEM may receive an event twice after a failure or restart, always with the same id. Elastic removes duplicates automatically (document id). For the other destinations, duplicates are removed with the `id` field in the SIEM.
- **Syslog acknowledgement.** RFC 5424/5425 syslog (QRadar and generic syslog) has no application-level acknowledgement. A batch counts as delivered when the TLS stream closes cleanly.
- **Splunk.** Splunk HEC indexer acknowledgement is not used. A batch counts as delivered on an HTTP 200 response.
- **Not available.** Client-certificate (mutual TLS) authentication to syslog receivers, Elastic Cloud ID and basic authentication, and CEF output are not available in this version.
- **Backfill.** Records already archived to object storage and removed from local storage are not forwarded when a destination is turned on with "all records stored on this server".
- **Retention.** While an enabled destination is failing, local retention keeps the records it has not received. An administrator can skip them in the console. Local storage can grow until the destination is repaired or skipped.
- **Single instance.** Forwarding runs in the server process. Running several server instances against one database is not supported, as before.
- **Verification.** The integrations were verified against mock endpoints using real TLS with a test CA. They were not verified against live Splunk, Datadog, Sumo Logic, QRadar or Elastic accounts.
- **Logos.** IBM does not publish a separate QRadar logo for third-party use, so the IBM logo is shown with the product name.

## 0.5.0 (pre-release, internal)

### Scope

Renames the product from GT Edge Observability and Audit Server to **GT Log Server** throughout the server stack: web console, API product fields, documentation, installer, container image, systemd unit, package and command line. Function, data formats, the ingest protocol and the security model are unchanged. Existing installations and GT Edge Desktop 4.3.43 and later continue to work without changes. The version is raised to 0.5.0 rather than 0.4.1 because names used in deployment (installation directory, Compose project, systemd unit, image and command name) change for new installations. This pre-release is intended for internal evaluation.

### Changes

1. **Product name.** The web console title, sign-in page, header, setup guide, Desktop connection instructions and change-password page show "GT Log Server".
2. **API.** `GET /v1/info`, `GET /v1/ping` and `GET /auth/config` return `"product": "GT Log Server"`. `/v1/info` and `/v1/ping` add `"productId": "gt-log-server"`; `/v1/info` lists `formerNames`. No endpoint, field or header was removed or renamed.
3. **Records and files written by the server.** New export manifests, backup manifests and archive table metadata carry the new product name. Exports, backups and archives written by earlier versions remain valid; their product field is not used for verification.
4. **Database.** Migration `006_product_name.sql` changes only the wording of the append-only guard's error message. Triggers, tables and data are unchanged.
5. **Installer.** New installations use `/opt/gt-log`, the `gt-log` Compose project (written to `.env` as `COMPOSE_PROJECT_NAME`), `/var/lib/gt-log` and `/etc/gt-log` for the optional encrypted volume, a `gt-log-<host>` Cloudflare tunnel and the `gt-log.service` systemd unit. Installations made before 0.5.0 are detected and keep `/opt/gt-obs`, the `gt-obs` Compose project and database volume, the LUKS volume and the tunnel; re-running the installer replaces `gt-obs.service` with `gt-log.service`. Installer version 0.5.0.
6. **Container.** Image `gt-log-server:local` with OCI title "GT Log Server". The Compose service names (`db`, `app`, `cloudflared`) and the default Compose project name (`gt-obs`, kept so that existing database volumes stay attached) are unchanged.
7. **Package and command line.** Package `gt-log-server`; command `gt-log`, with `gt-obs` kept as an alias.
8. **Documentation.** All guides, the README files, the Desktop sender specification and the protocol description use the new name; the deployment guide describes the compatibility rules for existing installations.

### Security and audit impact

- No change to encryption, keys, access control, the hash chain or audit logging. Records, archives and backups written before the rename verify as before.
- The append-only guard's behaviour is unchanged; only its error text names the new product.
- API keys (`gtobs_` prefix), session cookies and secret file names are unchanged, so no credential is reissued or invalidated.

### Known limitations

- The GitHub repositories are still named GT-Edge-Observability-Server; renaming them requires an organisation administrator.
- Environment variables keep the `OBS_` prefix, secret files keep their names (`obs_admin_token`, `obs_encryption_keys`), the API key prefix stays `gtobs_`, the database user and name stay `obs`, and backup object names keep the `gt-edge-audit` prefix. No `GT_LOG_*` aliases were introduced.
- Existing installations keep the former directory, Compose project, volume, LUKS and tunnel names. Changing them would require moving the database volume and is not automated.
- The reference client file keeps its name (`client/gtedge-obs-client.js`).
- GT Edge Desktop shows the new name from 4.3.46; earlier Desktop versions show the former name but are otherwise fully compatible.
- Verified with the automated test suite (including SeaweedFS) and a container build and run. The installer's upgrade path on a host with an existing installation was verified by unit tests of the name detection, not on a real host.

## 0.4.0 (pre-release, internal)

### Scope

Adds server-side encryption of everything the server writes to object storage, and moves all post-deployment administration into the web console so that operating the server requires no programming, SQL, command-line or configuration-file skills. The ingest protocol and GT Edge Desktop are unchanged. Environment variables remain available as optional overrides.

### Changes

1. **Encryption of the archive before upload.** Parquet data files in object storage are encrypted with Parquet modular encryption (AES-GCM; pages and footer encrypted and authenticated). Iceberg manifests, manifest lists and table metadata files are sealed whole with AES-256-GCM, with the object name bound as additional authenticated data. `version-hint.text` holds only a version number and is not encrypted. Encryption is on by default (`OBS_LAKE_ENCRYPTION=true`).
2. **Server-managed key hierarchy.** The master key (the existing record encryption key, `OBS_ENCRYPTION_KEYS`) wraps storage keys of 256 bits that are generated by the server and stored only in wrapped form (migration `005_keys_users.sql`, table `storage_keys`). Each archive file names its storage key. A keyring with the wrapped storage keys is kept in the bucket (`<prefix>/lake/_keys/keyring.json`) so that the archive can be recovered from the bucket and the master key.
3. **Key rotation.** Storage keys rotate automatically (default every 90 days; 30, 90, 180, 365 days or never, set in the console) and on request (Settings, Encryption, Rotate storage key now). Files keep the key they were written with; retired keys remain available for reading. After a master key rotation, the console identifies storage keys still wrapped by the previous master key and re-wraps them on request.
4. **Fail-closed behaviour.** With encryption on and no master key configured, the server uploads nothing and reports and audits the failure.
5. **Transparent decryption.** Search, conversation views, the model report, overview counts, exports, retention purges and the integrity check read and decrypt archived records on the server. Archive reads use the server's catalog of archived files and their storage keys.
6. **Tamper evidence for encrypted files.** A changed byte, a file written without the key, a swapped archive file or a moved or changed metadata file fails authentication or the hash-chain check. The integrity check names the affected file.
7. **First-run setup guide.** After installation, an administrator signs in with the setup token printed by the installer and is guided through: own admin account, object storage with connection test, streaming and local retention, encryption, scheduled backups, single sign-on and users, and the first Desktop API key. Steps can be skipped and resumed; the overview shows the status of each area.
8. **Settings in the web console.** New Settings sections: Object storage (provider, endpoint, region, bucket, folder, keys; Test connection; saving always tests first), Streaming (on/off, upload interval, status, Upload now), Encryption (status, storage keys, rotation, re-wrap, automatic rotation), Retention, Users and roles, Single sign-on (with Test provider), and Setup guide. Backups use a schedule picker instead of a cron expression. Values set in the server environment take precedence and are shown as "set by server".
9. **Console user accounts.** Administrators add users with a role (admin, auditor, security). Local accounts receive a one-time temporary password that must be changed at first sign-in (enforced by the server), use scrypt password hashes and a minimum length of 12 characters, and are locked for 15 minutes after five failed sign-ins. Disabling a user ends their sessions immediately. Single sign-on users listed in the console receive the role set there; other users from an allowed domain receive the domain role chosen in the console.
10. **Secrets entered in the console.** The storage secret key and the SSO client secret are stored encrypted with the master key, are never returned by the API and are never written to logs or the audit log.
11. **Archive location protection.** Once archive files exist, the bucket, endpoint and folder cannot be changed in the console; credentials can still be changed.
12. **Backups.** Backups now include console users, storage keys (wrapped), console settings and the archive catalog, so that a restored server reads the existing archive with the same master key.
13. **Installer.** Object storage set-up is optional at install time; the closing message directs the administrator to the setup guide. The example environment file no longer sets streaming or single sign-on values, so that they can be managed in the console.
14. **API.** New administrator endpoints: `/api/setup`, `/api/setup/complete`, `/api/storage`, `/api/storage/test`, `/api/lake/settings`, `/api/encryption`, `/api/encryption/rotate`, `/api/encryption/rewrap`, `/api/encryption/settings`, `/api/sso`, `/api/sso/test`, `/api/users`, `/api/users/{email}`, `/api/users/{email}/reset-password`; `POST /auth/login` accepts email and password; new `POST /auth/password`.
15. **Documentation.** Updated security, analytics, deployment, backup and single sign-on guides.

### Security and audit impact

- Archive data and metadata in object storage are no longer readable by the storage provider or by anyone holding a copy of the bucket without the server's master key. Scheduled backups remain encrypted by the server as before.
- Key material is never logged, returned by the API or written to the audit log. New audit entries: `storage_key.create`, `storage_key.rotate`, `storage_key.rewrap`, `storage_key.settings`.
- Configuration changes made in the console are audited with the names of the changed fields and without secret values: `storage.update`, `storage.test`, `lake.settings`, `sso.update`, `sso.test`, `setup.complete`. User administration and sign-ins are audited: `user.create`, `user.update`, `user.password_reset`, `user.password_change`, `login`, `login.failed`.
- The master key now also protects the storage keys and the console-stored secrets. Loss of the master key makes the database, the archive and the console-stored secrets unreadable. The master key must be backed up separately from the server and from the backups.
- External SQL engines (Trino, Dremio, Spark, PyIceberg) cannot read the encrypted archive. Direct access requires `OBS_LAKE_ENCRYPTION=false`, which stores newly archived records unencrypted in the bucket (see docs/SQL_ANALYTICS.md).
- Administrators can now change object storage and single sign-on settings without server access. These actions are limited to the admin role and are audited.

### Known limitations

- Restore from backup remains a command-line procedure for the server administrator, because a restore requires an empty database and any use of the web console writes audit records.
- Archive files written by 0.3.0 remain unencrypted; they stay readable and are counted in Settings, Encryption. They are not re-encrypted.
- Trino and Dremio cannot read the archive while encryption is on; there is no key-provider integration for external engines.
- Rotating the master key requires a change to the server's key file and a restart, followed by Re-protect keys in the console. Local database records written under a previous master key still require that key until retention removes them.
- Archive object names reveal the tenant, day, record type, first sequence number and storage key id. Object sizes and counts are visible to the storage provider.
- Small Parquet files are not compacted, and unreferenced files left by interrupted uploads are not removed from the bucket.
- Settings set in the server environment cannot be changed in the console. Servers upgraded from 0.3.0 keep the values in their `.env` until removed (see docs/DEPLOY.md).
- Single sign-on remains OpenID Connect only; SAML is not supported.
- Verified against an in-process S3-compatible test server and SeaweedFS, and in headless Chrome for the setup guide. Not verified against live AWS S3, Cloudflare R2 or Backblaze B2 accounts, or with a real identity provider (a simulated OpenID Connect provider was used). PyIceberg and Trino were not re-run for 0.4.0. The arm64 image was not built.

## 0.3.0 (pre-release, internal)

### Scope

Adds near-real-time streaming of all audit records to the object storage the server is connected to, stored as an Apache Iceberg table of Parquet files, and local retention expressed in days, weeks or months. Records removed from local storage remain available to users through the existing search, conversation, model and export functions. All components run inside the server process; no additional service is required. The ingest protocol and GT Edge Desktop are unchanged.

### Changes

1. **Streaming to object storage.** When `OBS_LAKE_ENABLED=true`, the server uploads new records every few seconds (`OBS_LAKE_FLUSH_SECONDS`, default 5) to the bucket configured for backups (AWS S3, Cloudflare R2, Backblaze B2, MinIO or another S3-compatible store). All record types are included: administrative audit entries, conversations, events including API calls, logs, metrics and system information.
2. **Iceberg and Parquet format.** Records are written as Parquet files in an Apache Iceberg (format version 2) table, partitioned by tenant (`OBS_LAKE_TENANT`), day and record type. The hash chain fields (`seq`, `hv`, `prev_hash`, `hash`) are stored with every row.
3. **In-process implementation.** Parquet files are written by an embedded DuckDB engine; Iceberg manifests and table metadata are written by the server; the Iceberg catalog is kept in the server's PostgreSQL database in the layout of the Iceberg JDBC catalog (migration `004_lake.sql`). The DuckDB extensions used (`httpfs`, `avro`, `iceberg`) are included in the image at build time and are not downloaded at run time.
4. **Exactly-once commit.** The catalog pointer and the upload watermark are updated in one database transaction after all files are uploaded. An interrupted upload leaves only unreferenced files and is repeated; records are neither skipped nor committed twice. Concurrent uploads are serialised.
5. **Integrity before archiving.** Each record is checked against its hash before it is written. A mismatch stops streaming and is recorded in the audit log.
6. **Unified queries.** Search, filters, time ranges, paging, conversation threads, conversation text search, the model report, the overview and auditor exports read recent records from PostgreSQL and older records from the Iceberg table, merge them by sequence number and remove duplicates. Users do not see or write SQL. Role restrictions and read auditing apply to archived records in the same way as to local records.
7. **Integrity check over the archive.** The integrity check (web console, `GET /api/verify`) verifies the archived chain and its link to the local chain when streaming is enabled. New command `verify-lake`.
8. **Local retention in days, weeks or months.** Configurable in the web console and by `OBS_LOCAL_RETENTION` (for example `6 months`). Months are calendar months. Settings saved by 0.1 or 0.2 (`retentionDays`) are preserved.
9. **Retention after confirmed upload.** With streaming enabled, retention removes local records only up to the upload watermark. If object storage is unavailable, records are kept locally until upload succeeds.
10. **Audit of streaming failures and backlog.** New audit entries `lake.failed`, `lake.recovered`, `lake.backlog` (thresholds `OBS_LAKE_BACKLOG_ALERT_RECORDS`, `OBS_LAKE_BACKLOG_ALERT_SECONDS`) and `lake.flush`. Streaming state is shown to administrators in Settings and by `GET /api/lake`.
11. **Command line.** New commands `lake-status`, `lake-flush` and `verify-lake`.
12. **Installer.** Offers streaming when a storage destination is configured (`OBS_LAKE_ENABLED`, `OBS_LAKE_FLUSH_SECONDS` in unattended mode).
13. **Container image.** Base image changed from `node:22-alpine` to `node:22-bookworm-slim`, as required by the embedded engine (linux/amd64 and linux/arm64).
14. **Documentation.** New guide [docs/SQL_ANALYTICS.md](docs/SQL_ANALYTICS.md) describing the table layout and, for administrators only, optional connection of DuckDB, Trino, Apache Spark, PyIceberg and Dremio, including an optional `dremio` Docker Compose profile that is not started by default. Updated security, deployment and backup guides.

### Security and audit impact

- **The archive in object storage is not encrypted by the server.** Records, including conversation text unless capture is disabled or redaction is enabled, are stored in plain form so that they can be queried and the hash chain verified. Server-side encryption, restricted credentials and access logging must be configured at the storage provider. Scheduled backups remain encrypted by the server.
- External SQL engines read the bucket directly and are not subject to the server's roles or audit log. Their use is optional and limited to administrators; a read-only storage credential and the read-only database role described in the analytics guide are recommended.
- Records are removed from local storage only after their upload is confirmed in the same transaction that commits the Iceberg table, and each removal leaves a chain anchor as before. The hash chain is verifiable across the archived and local records.
- Storage credentials are read from secret files or the environment and are never logged, returned by the API or written to the audit log. Failure messages are scrubbed of credentials.
- The server makes additional outbound connections to the configured object storage (uploads and reads of its own archive). It still initiates no connection to Desktop endpoints.

### Known limitations

- Each server must write to its own table location (distinct `OBS_BACKUP_S3_PREFIX`, `OBS_LAKE_PREFIX` or `OBS_LAKE_TABLE`). Two servers must not share one table.
- Small Parquet files are not compacted, and expired snapshots and unreferenced files are not removed from the bucket. Table metadata keeps the latest 100 snapshots and manifests are merged above `OBS_LAKE_MAX_MANIFESTS`.
- The archive is not subject to the local retention period. Retention of archived data must be managed by the organisation; storage lifecycle rules must not delete individual files under the table location, as this makes the table unreadable.
- Text search in archived records uses case-insensitive substring matching, whereas local records use full-text matching; results can differ for some queries.
- Device detail pages and metric charts show locally stored records only.
- A rewritten archive file is reported by the integrity check as unreadable or as a content mismatch, depending on whether its size changed.
- Verified against an in-process S3-compatible test server and SeaweedFS. Not verified against live AWS S3, Cloudflare R2 or Backblaze B2 accounts. The table was read by PyIceberg 0.12 and Trino 484; Dremio and Apache Spark connection steps were not run. The arm64 image was not built.

## 0.2.0 (pre-release, internal)

### Scope

Renames the product to **GT Edge Observability and Audit Server** and extends it from a log collector to an audit trail of conversation activity and major system events, with scheduled backups to object storage.

### Changes

1. **Conversation audit trail.** New record type `conversation`: prompt and response with the model identifier and provider for each turn, user, device, thread and token counts. Accepts the field names sent by GT Edge Desktop 4.3.43 (`userPrompt`, `modelResponse`, string `model`, `chatId`) as well as `prompt`/`response`; accepts conversation items inside `events` with `kind: "conversation"`.
2. **Event kinds.** `access` (sign-in and sign-out, role changes), `model_change`, `kill_switch`, `system`, `usage`, `api_call` and `network`. Every record carries an actor; records without one are attributed to `device:<id>`.
3. **Metrics and API-call records** remain enabled; each can be disabled on the server (`OBS_ACCEPT_METRICS`, `OBS_ACCEPT_API_CALLS`, `OBS_ACCEPT_LOGS`). API-call records store no bodies, headers or query strings.
4. **Role-based access.** New `security` role (events and access logs without conversation text). Conversation text is limited to `admin` and `auditor`; reads are recorded in the audit log.
5. **Redaction.** Optional redaction of personal data and secrets in conversation text (`OBS_REDACTION=pii|custom`) and an option to store fingerprints only (`OBS_CAPTURE_CONTENT=false`).
6. **Web console.** Conversations, Models (models in use, model changes, kill switch operations) and Backups views; updated overview.
7. **Scheduled backups.** Cron-scheduled, administrator-configurable backups of PostgreSQL audit data, including the hash chain, to S3-compatible object storage: AWS S3, Cloudflare R2, **Backblaze B2** and MinIO. Backups are compressed and encrypted (AES-256-GCM) before upload, rotated by retention, and every run, rotation, test, settings change and restore is recorded in the audit log. Command-line `backup-now`, `backup-list` and `restore`. Documented restore procedure ([docs/BACKUP.md](docs/BACKUP.md)).
8. **Installer.** Optional backup configuration (provider, bucket, credentials stored as secret files) and a separate backup encryption key.
9. **Hash version 2.** The chain now also covers actor, model, provider and conversation identifier. Records written by 0.1.0 remain valid and verifiable.
10. **Documentation.** Ingest protocol (schema 2), Desktop sender specification for GT Edge Desktop 4.3.43, security model, deployment and backup guides.

### Security and audit impact

- Conversation text is now stored. It is encrypted at rest, restricted by role, optionally redacted, and each read is logged.
- The hash chain covers additional fields (`hv` 2). Verification of existing databases continues to work.
- Backups leave the server only in encrypted form. Storage credentials are read from secret files or the environment and are never logged, returned by the API or written to the audit log.
- The server makes outbound connections to the configured object storage when backups are enabled (upload and rotation only). It still initiates no connection to Desktop endpoints.

### Known limitations

- Upgrade from 0.1.0 was verified: existing records (hash version 1) continue to verify after migration 003.
- Restore reads the backup into memory and must target an empty database.
- Backups to AWS S3, Cloudflare R2 and Backblaze B2 were verified against a simulated S3 server and an S3-compatible gateway (SeaweedFS), not against live accounts of those providers.
- SAML single sign-on is not available (OpenID Connect only).
- Retention is measured from the time of receipt and removes the oldest records as one contiguous block.
- Backblaze B2 retains deleted object versions until a lifecycle rule removes them ([docs/BACKUP.md](docs/BACKUP.md)).

## 0.1.0

First release: push-only ingest from GT Edge Desktop over TLS 1.3, per-device API keys, append-only SHA-256 hash-chained storage with verification, retention and legal hold, search and auditor export with integrity hashes, administrative audit log, AES-256-GCM encryption at rest, PostgreSQL over TLS 1.3, OpenID Connect single sign-on, and an installer with Cloudflare Tunnel support.
