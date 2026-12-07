# Running GT Edge Endpoint Manager on a Mac (0.6.5)

The same installer works on macOS 13 or newer, on Apple Silicon and Intel:

```bash
git clone https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager.git
cd GT-Edge-Endpoint-Manager
sudo ./install-gt-edge-endpoint-manager.sh
```

Run it with `sudo` from your own account (not a root shell): Homebrew and Docker run as you.

## What is different from Linux

| | Linux | macOS |
|---|---|---|
| Tools | apt (curl, openssl, jq, git, cryptsetup) | Homebrew (jq, openssl@3, git) and Homebrew bash (macOS ships bash 3.2; the installer re-runs itself with bash 4+) |
| Docker | Docker Engine (installed for you) | Docker Desktop, OrbStack or Colima, already installed or installed for you with Homebrew (`OBS_MAC_DOCKER=colima\|orbstack\|docker-desktop`) |
| Server | Linux containers | the same Linux containers, in Docker's small VM (linux/arm64 on Apple Silicon, linux/amd64 on Intel), DuckDB included |
| AVX2 check | x86-64 only | Intel Macs only (`sysctl machdep.cpu.leaf7_features`); skipped on Apple Silicon |
| Folder | `/opt/gt-edge-em`, owned by root | `/opt/gt-edge-em`; code owned by root and read-only, `secrets/`, `certs/` and `.env` owned by you (Docker runs as you), `secrets/` mode 700 |
| Host binding | `/etc/machine-id` | the hardware `IOPlatformUUID`, copied by the installer to `/opt/gt-edge-em/host/machine-id` (root-owned) and mounted read-only; `--validate` compares it with the hardware |
| Encryption at rest | optional LUKS2 volume | FileVault (checked; there is no LUKS on macOS) |
| Start at boot | `gt-edge-endpoint-manager.service` (hardened) | launchd daemon `ai.gtedge.endpoint-manager` running `deploy/macos-start.sh` as you; it waits for Docker (and starts Colima) |
| Certificates and keys | files in `secrets/` and `certs/` | the same files; the macOS keychain is not used because the containers must read them |
| PostgreSQL TLS key | owned by the postgres user | copied inside the container before start (`docker-compose.macos.yml`), because shared Mac files do not keep Linux owners |

## Checks that are skipped or weaker on a Mac

- No immutable flag (`chattr +i`) on the code; it is root-owned and read-only instead.
- No systemd hardening (`ProtectSystem`, `NoNewPrivileges`); launchd has no equivalent for a Docker client.
- No LUKS volume; rely on FileVault.
- The host identity file is a copy of the hardware UUID, which an administrator could edit; `--validate` reports a mismatch.
- Docker Desktop only shares some folders with its VM. The installer checks that `/opt/gt-edge-em` can be mounted and tells you how to share it (Docker Desktop: Settings, Resources, File sharing; Colima: `colima start --mount /opt/gt-edge-em:w`, which the installer does for you). OrbStack shares every folder.
- A launchd daemon starts at boot, but Docker Desktop and OrbStack start when you sign in. For a Mac that must serve without anyone signed in, use Colima.
- Docker Desktop needs a paid subscription in larger companies. Colima and OrbStack (personal use) do not.

Everything else (the console, endpoint profiles, the Deployment country lock, backups, code integrity, `sudo gt-edge-em`) is the same.
