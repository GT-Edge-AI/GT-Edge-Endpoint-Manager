# Deployment country, host binding and backup watermarks (0.6.4)

GT Edge Endpoint Manager is locked to the country where it is deployed, and to the GT Edge Desktop data mode for that country. The lock also binds the server to its host. This happens once, during setup, and **can never be changed**.

## Setting it (web console)

Sign in as the super admin. The setup guide opens at **Deployment country**, which is also under **Settings, Deployment country**.

1. **Server is located in.** The server suggests a country from its public IP address. Confirm the suggestion or pick another country.
2. **Lock to.** Choose the data mode. The country's own mode is preselected: US Business for the United States, EU / EEA for Germany, and so on. US Military (FedRAMP authorized providers only) is offered for the United States only. Private Mode and Regional / Other are offered everywhere.
3. Press **Lock permanently**. To confirm, type the country name in the dialog.

The setting is then read-only in the console.

Command line, the secondary path, run inside the app container:

```bash
docker compose exec app node src/cli.js deployment --suggest      # status and suggestion (JSON)
docker compose exec app node src/cli.js lock-deployment DE eu --confirm "Germany"
```

`sudo ./install-gt-edge-endpoint-manager.sh --validate` shows the lock, and so does `GET /v1/info`, under `deployment` with country and mode only, never the host ID. Desktop config files carry it under `deployment`.

## The country suggestion

- **Country lookup.** Done offline with the **IP to Country Lite** database by [DB-IP](https://db-ip.com), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It is downloaded once when the image is built and kept in `vendor/dbip/`.
- **Public address.** Taken from `OBS_SERVER_PUBLIC_IP`, or from the host in `OBS_PUBLIC_URL` when that is a public address. Failing both, the server makes one optional HTTPS request to Cloudflare (US), `https://1.1.1.1/cdn-cgi/trace`, which gives up after 3 seconds.
- **Turning it off.** Set `OBS_GEOIP_ONLINE=off`, for example on air-gapped or FedRAMP sites. Nothing else is sent anywhere.
- **No answer.** Without a lookup the sysadmin picks the country by hand. A suggestion is never applied on its own.

## Countries and data modes

The countries are the ISO 3166-1 list. Each country maps to a data mode by its [World Bank region](https://api.worldbank.org/v2/country?format=json&per_page=400), with these exceptions:

- EU member states, the EEA EFTA states (Iceland, Liechtenstein, Norway) and the United Kingdom go to **EU / EEA**.
- East Asia & Pacific is split into **East Asia**, **Southeast Asia** (ASEAN and Timor-Leste) and **Australia & New Zealand**.

The list is built by `scripts/build-countries.py` from the snapshot `scripts/worldbank-countries-2026-12-07.json`. The mode ids and meanings are the same as in GT Edge Desktop (`src/lib/regions.js`).

## Write-once

- **API.** `POST /api/deployment/lock` works once and then answers 409. `PUT`, `PATCH` and `DELETE` on `/api/deployment` always answer 409.
- **Database.** The table `deployment_lock` holds at most one row, and a trigger refuses any `UPDATE`, `DELETE` or `TRUNCATE`.
- **No reset.** There is no reset command or admin override.
- **Changing country.** This means installing a new GT Edge Endpoint Manager with a fresh database.
- **Audit.** The lock is audited as `deployment.lock`.

## Host binding

- **Host ID.** When the lock is made, the server records a SHA-256 of the host ID. With Docker this is the host's `/etc/machine-id` (on a Mac, the hardware `IOPlatformUUID`, copied by the installer), mounted read-only at `/host/machine-id`. Outside Docker it is `/sys/class/dmi/id/product_uuid` when readable, otherwise `/etc/machine-id`. Set this with `OBS_HOST_ID_FILES`.
- **Why not the product UUID in Docker.** The product UUID is readable only by root, and the app container does not run as root.
- **Signature.** The lock row is signed with the server's Ed25519 key.
- **On every start.** The server checks the signature and the host ID. On another host it refuses to start, says why, and audits `deployment.host_mismatch`.
- **Moving.** A server cannot be moved. To move, install a new server on the new host and restore a backup into it (below).
- **Cloned VMs.** A cloned VM keeps the same machine ID. Give a clone a new ID (`systemd-machine-id-setup`) before installing.

## Backup watermarks

- **What it holds.** Every backup carries a watermark inside its encrypted payload: origin country, data mode, server ID, origin host ID, time and backup name. It is signed with the server's Ed25519 key. The backup itself is encrypted and authenticated (AES-256-GCM), so the watermark cannot be removed or changed without the backup key.
- **Where it can be restored.** A watermarked backup restores only into a server locked to the **same country**, and the signature is checked first. A restore needs an empty database, so it runs from the command line on a fresh install. `--lock-country` locks that fresh server permanently and binds it to its own host:

```bash
docker compose run --rm app node src/cli.js restore <backup> --lock-country DE --confirm "Germany"
```

- **Other countries.** A target locked to another country is refused. So is a `--lock-country` that does not match the watermark.
- **Old backups.** A backup without a watermark, made before 0.6.4 or before the origin server was locked, restores only into a fresh, unlocked server. Lock that server afterwards.
- **Audit.** Every backup (`backup.run`, with the watermark) and every restore attempt, refused (`backup.restore_refused`) or done (`backup.restore`), is audited. A refused attempt on a fresh database is held in `pending_audit` so the database stays empty, and is written into the audit chain right after the next successful restore.

## Limits

This is policy enforcement with a complete audit trail. It is **not** copy protection or DRM.

- **Root access, made harder (0.6.5).** The code is now signed per release and checked at start and every few minutes; a change stops the server or puts it into read-only alert mode, is audited and is reported to Desktop apps. The installed code is read-only and immutable, and the containers run read-only without privileges ([TAMPER.md](TAMPER.md)). This makes changing the code much harder and leaves a trace.
- **Root access, what remains.** It cannot make a machine trust itself. Someone with root on the host can still remove the protections on purpose, change the code together with the checker, edit the database directly, or edit the host ID file (on a Mac it is a copy of the hardware UUID). They can also decrypt backups if they hold the backup key. Exports, backups and forwarding to systems you control separately are what show such changes afterwards.
- **What it guarantees.** The server will not quietly run in another country or on another host, and every attempt is recorded and signed.
- **Migration.** Migrating a GT Log Server installation to GT Edge Endpoint Manager on the same host keeps the lock and the host binding (same database, same machine ID). See [MIGRATION.md](MIGRATION.md).
- **Keys.** Keep the backup key and the server master key away from people who should not move data.
