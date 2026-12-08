# Migrating from GT Log Server

GT Edge Endpoint Manager was called GT Log Server up to 0.6.4 (and GT Edge Observability and Audit Server before 0.5). From 0.6.5 the product uses one set of names and has no compatibility layer for the old ones:

| | GT Log Server (0.5 to 0.6.4) | GT Edge Endpoint Manager (0.6.5+) |
|---|---|---|
| Installer | `install.sh` | `install-gt-edge-endpoint-manager.sh` |
| Folder | `/opt/gt-log` (or `/opt/gt-obs`) | `/opt/gt-edge-em` |
| Boot service | `gt-log.service` | `gt-edge-endpoint-manager.service` (macOS: launchd `ai.gtedge.endpoint-manager`) |
| Admin command | `docker compose exec app node src/cli.js` / `gt-log` | `sudo gt-edge-em <command>` |
| Compose project, image | `gt-log`, `gt-log-server:local` | `gt-edge-em`, `gt-edge-endpoint-manager:local` |
| Repository | GT-Edge-AI/GT-Edge-Log-Server | [GT-Edge-AI/GT-Edge-Endpoint-Manager](https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager) |

## One-time migration

Run the new installer on the server that runs GT Log Server:

```bash
git clone https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager.git
cd GT-Edge-Endpoint-Manager
sudo ./install-gt-edge-endpoint-manager.sh --migrate
```

It finds `/opt/gt-log` (or `/opt/gt-obs`; another folder with `--from <dir>`), explains what it will do and asks once. It then:

1. Saves a database dump to `/var/backups/gt-edge-em/pre-migration-<time>.sql.gz` (root only; record contents stay encrypted in it).
2. Stops the old service (`gt-log.service`, and the containers). Volumes are never removed.
3. Puts the new code in `/opt/gt-edge-em` and **moves** `secrets/`, `certs/` and `desktop-configs/` there. The old `.env` is kept as it is, with the new project name, and `OBS_PG_VOLUME` pointing at the existing database volume (for example `gt-log_pgdata`). An encrypted LUKS volume stays where it is (its path is in `.env`).
4. Starts GT Edge Endpoint Manager on the same database and waits until it is healthy. Users, records, the audit trail, API keys, Desktop configs, settings, the **Deployment country lock** and the **host binding** are kept: they live in the database, and the host's machine ID does not change. The installer compares the lock before and after, and writes an `install.migrate` entry to the audit trail.
5. Installs `gt-edge-endpoint-manager.service` and `sudo gt-edge-em`, removes `gt-log.service` and the old image, and renames the old folder to `/opt/gt-log.migrated-<time>` (no secrets left in it). Delete it when you are happy.

If the new service does not come up healthy, the installer moves everything back and starts GT Log Server again, and says so.

Paired GT Edge Desktop apps keep working without any change: same address, same API keys, same certificate. Unattended: `--migrate --unattended` (or `OBS_MIGRATE=yes`).

GT Edge Endpoint Manager does not install next to GT Log Server (both use port 8088): the installer stops and asks you to migrate first.

## 0.6.6: migration from the installer menu, and the super admin

Run the 0.6.6 installer on the machine: it finds `/opt/gt-log` and offers **Upgrade** (option 2), which migrates the data, then keeps the old folder untouched as a backup. Databases from before 0.6.2 may have no super admin with a password: the migration now always ends with an active super admin. If there is none, the installer creates one and shows the password once. `--validate-and-reset-admin` does the same later. See DEPLOY.md, "Running the installer again".

## What else changed names

- SIEM forwarding: Splunk sourcetypes `gtedge_em:<category>`, Elastic index `logs-gtedge_em-default` and the `gtedge_em` field, Sumo category `gtedge-em/server`, syslog app name `gt-edge-endpoint-manager` and structured data `gtedgeem@32473`, Datadog source `gt-edge-endpoint-manager`, webhook headers `X-GTEdge-EM-Signature`, `X-GTEdge-EM-Timestamp` and `X-GTEdge-EM-Batch-Id`. Destinations you set up keep the values saved in them; update searches and receivers that match the old names.
- `/v1/info` reports `product: "GT Edge Endpoint Manager"` and `productId: "gt-edge-endpoint-manager"` (no `formerNames`).
- The console remembers its theme under `gtem-theme` (choose it once more).
- Kept on purpose: the `OBS_` setting names, `gtobs_` API keys, the `obs` database, and the identifiers inside signed data (the Desktop config file format v1 `.gtlogcfg`, read by GT Edge Desktop 4.3.65+; the deployment lock, backup watermark and host ID formats). They are protocol constants, not product names, and changing them would break paired Desktops, existing locks and backups.

Old GitHub releases and tags of GT Log Server stay where they are.
