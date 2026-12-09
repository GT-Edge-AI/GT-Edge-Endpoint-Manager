#!/usr/bin/env bash
# GT Edge Endpoint Manager installer (Ubuntu 22.04+ / Debian 12+ on x86_64 or arm64, macOS 13+ on Apple Silicon or Intel).
# GT Edge Endpoint Manager was called GT Log Server up to 0.6.4. An existing /opt/gt-log (or older /opt/gt-obs)
# installation is found and can be migrated once (--migrate); see docs/MIGRATION.md.
#
# What it does:
#   1. Checks the host, installs Docker (with the compose plugin), openssl, jq and cryptsetup.
#   2. Optionally puts the PostgreSQL data on an encrypted (LUKS2) volume.
#   3. Generates secrets: database password, admin token, at-rest encryption key, and a private CA + TLS cert for
#      the database connection (TLS 1.3 only).
#   4. Makes the server reachable:
#        Cloudflare mode: asks for your Cloudflare API token, account and hostname, creates a Cloudflare Tunnel and a
#                         DNS record, and sets the hostname's minimum TLS version to 1.3. Same approach as the
#                         GT Edge AI OS server's Cloudflare install.
#        IP / LAN mode:   serves HTTPS (TLS 1.3 only) directly on https://<server IP>:8088 with your own certificate
#                         or a generated one.
#   5. Optionally configures scheduled, encrypted backups to object storage (AWS S3, Cloudflare R2, Backblaze B2, MinIO).
#   6. Starts everything with docker compose and waits for the health check.
#
# Your Cloudflare API token is only kept in memory while the installer runs. It is never written to disk or logs,
# and it is passed to curl on stdin (not the command line). Only the tunnel's own run token is saved, in
# secrets/tunnel.env (mode 600), because cloudflared needs it to connect.
#
# Usage: sudo ./install-gt-edge-endpoint-manager.sh [--dir /opt/gt-edge-em] [--mode cloudflare|ip] [--unattended] [--skip-docker-install]
#        sudo ./install-gt-edge-endpoint-manager.sh --migrate [--from /opt/gt-log]   one-time move of a GT Log Server installation
# An installation that already exists (0.6.6): run with no option and a menu offers 1 new install side by side, 2 upgrade,
# 3 full installation wipe (not recoverable), 4 validate and generate a new super admin password, 5 add a user, 6 quit.
# 0.6.7.1: after the first install the same menu is one word away:  endpoint-manager  (Upgrade there lists the installed
# version and the newer releases on GitHub to choose from; endpoint-manager help lists its script options).
# The same choices without a menu (nothing is ever overwritten or removed without one of them):
#        sudo ./install-gt-edge-endpoint-manager.sh --new-install [--dir <new folder>] [--port 8089]   next to the existing one: own folder, names and port
#        sudo ./install-gt-edge-endpoint-manager.sh --upgrade                                          keeps the data; also moves GT Log Server from /opt/gt-log
#        sudo ./install-gt-edge-endpoint-manager.sh --wipe [--confirm "NUCLEAR WIPE <host>"] [--no-reinstall]   backup first, then removes everything and installs clean
#        sudo ./install-gt-edge-endpoint-manager.sh --validate-and-reset-admin [email]                 validate, then create or reset the super admin (password shown once)
# Unattended mode reads: CF_API_TOKEN, CF_ACCOUNT_ID, OBS_HOSTNAME (cloudflare) or OBS_IP (ip), OBS_ENCRYPT_VOLUME=yes|no,
#                        OBS_VOLUME_GB, CF_ZONE_WIDE_TLS13=yes|no
#   Backups (optional): OBS_BACKUP_PROVIDER=s3|r2|b2|minio, OBS_BACKUP_BUCKET, OBS_BACKUP_REGION, OBS_BACKUP_ENDPOINT (minio, or to override),
#                       OBS_BACKUP_R2_ACCOUNT_ID (r2), OBS_BACKUP_KEY_ID, OBS_BACKUP_APP_KEY (Backblaze: keyID and applicationKey), OBS_BACKUP_SCHEDULE
#   Streaming (optional, needs the backup storage): OBS_LAKE_ENABLED=yes|no (default yes when storage is set), OBS_LAKE_FLUSH_SECONDS
#   CPU without AVX2 (some virtual machines hide it): --allow-no-avx2 or OBS_ALLOW_NO_AVX2=yes installs anyway, with streaming off
#   After install, any time:  sudo ./install-gt-edge-endpoint-manager.sh --validate                     check the whole installation, pass or fail per item
#                             sudo ./install-gt-edge-endpoint-manager.sh --reset-admin [email]          new super admin password (shown once on this terminal)
#                             sudo ./install-gt-edge-endpoint-manager.sh --add-user <email> <admin|auditor|security> [name]
#                             sudo ./install-gt-edge-endpoint-manager.sh --desktop-config ["label"] [days] [--require-send]  encrypted, signed config file for GT Edge Desktop (--require-send: conversations must be sent, send settings locked)
#                             sudo ./install-gt-edge-endpoint-manager.sh --configure-sso                 Google Workspace (or other OpenID Connect) sign-in
#                             sudo ./install-gt-edge-endpoint-manager.sh --postgres-connector [off]      0.6.7: publish PostgreSQL for reporting tools (TLS 1.3, SCRAM, optional
#                                 source-IP allow list; reads OBS_PG_CONNECTOR_PORT, OBS_PG_CONNECTOR_HOST, OBS_PG_CONNECTOR_ALLOW). Roles are made in the console.
#   Super admin at install:   OBS_ADMIN_EMAIL (default admin@gt-edge-em.local)
#   macOS: Docker Desktop, OrbStack or Colima (OBS_MAC_DOCKER=colima|orbstack|docker-desktop installs one with Homebrew)
#   Admin command on the host after install:  sudo gt-edge-em <command>   (for example: sudo gt-edge-em deployment)
#   Operator menu on the host after install:  endpoint-manager             (0.6.7.1; asks for sudo by itself)
set -euo pipefail

# macOS ships bash 3.2; this installer needs bash 4+ (Homebrew's bash). Re-run with it when it is there.
if [[ "${BASH_VERSINFO[0]}" -lt 4 ]]; then
  for b in /opt/homebrew/bin/bash /usr/local/bin/bash; do [[ -x "$b" ]] && exec "$b" "$0" "$@"; done
  echo "This installer needs bash 4 or newer. On macOS: brew install bash, then run it again." >&2; exit 1
fi

INSTALLER_VERSION="0.6.7.5"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # absolute, taken before anything changes directory
PRODUCT_NAME="GT Edge Endpoint Manager"
INSTALL_DIR=""          # default /opt/gt-edge-em
STACK_NAME="gt-edge-em" # compose project, /var/lib/<name>, /etc/<name>, LUKS mapper, tunnel name
SERVICE_NAME="gt-edge-endpoint-manager"   # systemd unit (Linux); launchd label ai.gtedge.endpoint-manager (macOS)
LAUNCHD_LABEL="ai.gtedge.endpoint-manager"
HOST_CMD="/usr/local/bin/gt-edge-em"
OS="$(uname -s)"        # Linux or Darwin
LEGACY_DIR=""           # a GT Log Server installation found on this host (/opt/gt-log, or /opt/gt-obs from before 0.5)
MIGRATE=false
MIGRATE_FROM=""
MIGRATION_BACKUP_DIR="${OBS_MIGRATION_BACKUP_DIR:-/var/backups/gt-edge-em}"
OPT_ROOT="${OBS_OPT_ROOT:-/opt}"; BIN_DIR="${OBS_BIN_DIR:-/usr/local/bin}"; LIB_ROOT="${OBS_LIB_ROOT:-/var/lib}"; ETC_ROOT="${OBS_ETC_ROOT:-/etc}"   # where the encrypted database volume and its key live (changed only by tests)
DIR_GIVEN=false         # --dir was given
EXISTING_DIRS=()        # GT Edge Endpoint Manager installations found on this host (0.6.6)
EXIST_LEGACY=false; EXIST_LEFT=()
SIDE_PORT=""
CONFIRM_PHRASE=""; NO_REINSTALL=false; REQUIRE_SEND=""
LAUNCHD_DIR="/Library/LaunchDaemons"; MAC_LOG_DIR="/Library/Logs/gt-edge-em"
SYSTEMD_DIR="/etc/systemd/system"
MODE=""
UNATTENDED=false
SKIP_DOCKER_INSTALL=false
ACTION=""              # install (default) | new-install | upgrade | wipe | validate | validate-admin | reset-admin | add-user | desktop-config | configure-sso
ACTION_ARGS=()
ALLOW_NO_AVX2=false
NO_AVX2=false           # set by check_cpu when the CPU does not report AVX2
MIN_RAM_GB=2
MIN_DISK_GB=10
SOURCE_REPO="${OBS_SOURCE_REPO:-https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager.git}"
CF_API="${CF_API:-https://api.cloudflare.com/client/v4}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
ok()   { echo -e "${GREEN}✓ $1${NC}"; }
err()  { echo -e "${RED}✗ $1${NC}" >&2; }
warn() { echo -e "${YELLOW}⚠ $1${NC}"; }
info() { echo -e "${BLUE}ℹ $1${NC}"; }
die()  { err "$1"; exit 1; }
header() {
  echo ""; echo -e "${BLUE}================================================================${NC}"
  echo -e "${BLUE}  ${PRODUCT_NAME}${NC}"
  echo -e "${BLUE}  Installer v${INSTALLER_VERSION}${NC}"
  echo -e "${BLUE}================================================================${NC}"; echo ""
}
ask() {  # ask "Question" default -> REPLY
  local q="$1" d="${2:-}"
  if $UNATTENDED; then REPLY="$d"; return; fi
  read -r -p "$q${d:+ [$d]}: " REPLY; REPLY="${REPLY:-$d}"
}
yesno() { ask "$1 (y/n)" "${2:-y}"; [[ "$REPLY" =~ ^[Yy] ]]; }

show_help() { awk 'NR>1 && !/^#/ {exit} NR>1' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help) show_help; exit 0 ;;
      -v|--version) echo "$INSTALLER_VERSION"; exit 0 ;;
      -d|--dir) INSTALL_DIR="${2:?--dir needs a folder}"; DIR_GIVEN=true; shift ;;
      -m|--mode) MODE="$2"; shift ;;
      -u|--unattended) UNATTENDED=true ;;
      --skip-docker-install) SKIP_DOCKER_INSTALL=true ;;
      --allow-no-avx2) ALLOW_NO_AVX2=true ;;
      --migrate) MIGRATE=true ;;
      --from) MIGRATE_FROM="$2"; MIGRATE=true; shift ;;
      --validate) ACTION=validate ;;
      --new-install) ACTION=new-install ;;
      --upgrade) ACTION=upgrade ;;
      --wipe) ACTION=wipe ;;
      --confirm) CONFIRM_PHRASE="${2:?--confirm needs the phrase}"; shift ;;
      --no-reinstall) NO_REINSTALL=true ;;
      --require-send) REQUIRE_SEND=yes ;;
      --port) SIDE_PORT="${2:?--port needs a number}"; shift ;;
      --validate-and-reset-admin) ACTION=validate-admin; [[ "${2:-}" != "" && "${2:-}" != -* ]] && { ACTION_ARGS=("$2"); shift; } ;;
      --reset-admin) ACTION=reset-admin; [[ "${2:-}" != "" && "${2:-}" != -* ]] && { ACTION_ARGS=("$2"); shift; } ;;
      --configure-sso) ACTION=configure-sso ;;
      --postgres-connector) ACTION=pg-connector; [[ "${2:-}" == off || "${2:-}" == on ]] && { ACTION_ARGS=("$2"); shift; } ;;
      --desktop-config) ACTION=desktop-config; while [[ "${2:-}" != "" && "${2:-}" != -* && ${#ACTION_ARGS[@]} -lt 2 ]]; do ACTION_ARGS+=("$2"); shift; done ;;
      --add-user) ACTION=add-user; while [[ "${2:-}" != "" && "${2:-}" != -* && ${#ACTION_ARGS[@]} -lt 3 ]]; do ACTION_ARGS+=("$2"); shift; done ;;
      *) die "Unknown option: $1 (see --help)" ;;
    esac; shift
  done
}

# 0.6.5: one set of names, GT Edge Endpoint Manager. A GT Log Server installation (0.5 to 0.6.4, /opt/gt-log; or
# /opt/gt-obs from before 0.5) is not upgraded in place: it is found here and migrated once, see migrate_legacy.
resolve_names() {
  [[ -n "$INSTALL_DIR" ]] || INSTALL_DIR="$OPT_ROOT/gt-edge-em"
  STACK_NAME=gt-edge-em
  LEGACY_DIR=""
  if [[ -n "$MIGRATE_FROM" ]]; then LEGACY_DIR="${MIGRATE_FROM%/}"
  else local d; for d in "$OPT_ROOT/gt-log" "$OPT_ROOT/gt-obs"; do [[ -f "$d/.env" && -f "$d/docker-compose.yml" ]] && { LEGACY_DIR="$d"; break; }; done; fi
  return 0
}

# ---------- checks ----------
check_root() { [[ $EUID -eq 0 ]] || die "Please run as root: sudo $0"; }
check_os() {
  if [[ "$OS" == Darwin ]]; then
    local v; v=$(sw_vers -productVersion 2>/dev/null || echo 0)
    [[ "${v%%.*}" -ge 13 ]] 2>/dev/null && ok "Operating system: macOS $v" || warn "Tested on macOS 13 and newer; found macOS $v. Continuing."
    case "$(uname -m)" in arm64) ok "Architecture: Apple Silicon (arm64)" ;; x86_64) ok "Architecture: Intel (x86_64)" ;; *) die "Unsupported architecture $(uname -m)" ;; esac
    [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]] || die "On macOS run this with sudo from your own account (Docker and Homebrew run as you): sudo $0"
    return 0
  fi
  [[ -f /etc/os-release ]] || die "Cannot detect the operating system"
  . /etc/os-release
  case "$ID" in ubuntu|debian) ok "Operating system: $PRETTY_NAME" ;; *) warn "Tested on Ubuntu and Debian; found $PRETTY_NAME. Continuing." ;; esac
  case "$(uname -m)" in x86_64|aarch64) ok "Architecture: $(uname -m)" ;; *) die "Unsupported architecture $(uname -m)" ;; esac
}
check_resources() {
  local ram_gb disk_gb
  local parent; parent="$(dirname "$INSTALL_DIR")"; [[ -d "$parent" ]] || parent=/
  if [[ "$OS" == Darwin ]]; then
    ram_gb=$(( $(sysctl -n hw.memsize) / 1024 / 1024 / 1024 ))
    disk_gb=$(df -g "$parent" | awk 'NR==2 {print $4}')
  else
    ram_gb=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
    disk_gb=$(df -BG --output=avail "$parent" | tail -1 | tr -dc '0-9')
  fi
  [[ ${ram_gb:-0} -ge $MIN_RAM_GB ]] && ok "Memory: ${ram_gb} GB" || warn "Memory: ${ram_gb} GB (recommended ${MIN_RAM_GB} GB+)"
  [[ ${disk_gb:-0} -ge $MIN_DISK_GB ]] && ok "Free disk: ${disk_gb} GB" || die "Free disk: ${disk_gb} GB (need ${MIN_DISK_GB} GB+)"
}

# 0.6.4: the Deployment country lock binds the server to this host by its machine ID, mounted read-only into the app
# container. Linux: /etc/machine-id. macOS (0.6.5): the hardware IOPlatformUUID, which the installer copies into a
# root-owned file the container can read (Docker on a Mac cannot mount /etc); --validate compares it with the hardware.
mac_platform_uuid() { ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformUUID/ {print $4; exit}'; }
HOST_ID_FILE=/etc/machine-id
check_machine_id() {
  if [[ "$OS" == Darwin ]]; then
    local u; u=$(mac_platform_uuid); [[ "$u" =~ ^[0-9A-Fa-f-]{36}$ ]] || die "Could not read this Mac's hardware UUID (ioreg IOPlatformUUID)"
    HOST_ID_FILE="$INSTALL_DIR/host/machine-id"; ok "Hardware UUID present (used to bind the server to this Mac)"; return 0
  fi
  if [[ -s /etc/machine-id ]]; then ok "Host machine ID present (used to bind the server to this host)"; return 0; fi
  if command -v systemd-machine-id-setup >/dev/null 2>&1; then systemd-machine-id-setup >/dev/null 2>&1 || true; fi
  if [[ ! -s /etc/machine-id ]] && command -v dbus-uuidgen >/dev/null 2>&1; then dbus-uuidgen > /etc/machine-id 2>/dev/null || true; fi
  [[ -s /etc/machine-id ]] && ok "Host machine ID created" || die "This host has no /etc/machine-id. Create one with: sudo systemd-machine-id-setup"
}
write_mac_host_id() {
  [[ "$OS" == Darwin ]] || return 0
  mkdir -p "$INSTALL_DIR/host"; ( umask 022; printf '%s\n' "$(mac_platform_uuid)" > "$INSTALL_DIR/host/machine-id" )
  chown -R root:wheel "$INSTALL_DIR/host"; chmod 755 "$INSTALL_DIR/host"; chmod 644 "$INSTALL_DIR/host/machine-id"
}

# The embedded DuckDB engine (streaming to object storage, archive reads) needs an x86-64 CPU with AVX2. On a CPU that
# does not report it, the engine crashes with "Illegal instruction" (exit code 132). Virtual machines often hide AVX2
# behind a generic CPU type, so say so up front, before anything is installed. (0.6.1)
check_cpu() {
  [[ "$(uname -m)" == "x86_64" ]] || return 0      # arm64 (Apple Silicon, Linux arm64) builds of DuckDB need no AVX2
  local flags
  if [[ "$OS" == Darwin ]]; then flags=$(sysctl -n machdep.cpu.leaf7_features machdep.cpu.features 2>/dev/null | tr 'A-Z' 'a-z' | tr '\n' ' ' || true)
  else flags=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null || true); fi
  [[ -n "$flags" ]] || { warn "Could not read the CPU features; continuing"; return 0; }
  if [[ " $flags " == *" avx2 "* ]]; then ok "CPU supports AVX2"; return 0; fi
  NO_AVX2=true
  echo ""; err "This machine's CPU does not report AVX2."
  echo "  ${PRODUCT_NAME}'s streaming and archive engine (DuckDB) needs it, and would stop with 'Illegal instruction' (exit code 132)."
  echo "  This is almost always a virtual machine whose CPU type hides it. To fix it:"
  echo "    Proxmox:        VM > Hardware > Processors > Type: host   (then stop and start the VM)"
  echo "    KVM / libvirt:  CPU mode host-passthrough"
  echo "    VMware / Hyper-V / cloud: choose a CPU type or instance family with AVX2 (Intel Haswell 2013 / AMD 2015 or newer)"
  echo "  Check with:  grep -o -w avx2 /proc/cpuinfo | sort -u     (it should print: avx2)"
  if [[ "${OBS_ALLOW_NO_AVX2:-}" =~ ^(yes|true|1)$ ]]; then ALLOW_NO_AVX2=true; fi
  if ! $ALLOW_NO_AVX2 && ! $UNATTENDED; then
    echo ""; yesno "Install anyway, with streaming to object storage turned off? (Everything else works.)" "n" && ALLOW_NO_AVX2=true || true
  fi
  $ALLOW_NO_AVX2 || die "Stopping before anything is installed. Change the CPU type and run this installer again (or use --allow-no-avx2)."
  warn "Continuing without AVX2: streaming to object storage and archive reads will be off."
}

# ---------- dependencies ----------
install_deps() {
  if [[ "$OS" == Darwin ]]; then install_deps_mac; return; fi
  info "Installing tools (curl, openssl, jq, git, cryptsetup)"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates openssl jq git cryptsetup >/dev/null
  ok "Tools installed"
  if $SKIP_DOCKER_INSTALL; then command -v docker >/dev/null || die "Docker not found and --skip-docker-install was given"; return; fi
  if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then ok "Docker already installed ($(docker --version | cut -d, -f1))"; return; fi
  info "Installing Docker"
  curl -fsSL https://get.docker.com | sh >/dev/null
  systemctl enable --now docker >/dev/null 2>&1 || true
  docker compose version >/dev/null 2>&1 || die "Docker compose plugin is missing after install"
  ok "Docker installed"
}

# ---------- macOS (0.6.5) ----------
# Docker on a Mac runs inside a small Linux VM (Docker Desktop, OrbStack or Colima) that belongs to the signed-in user,
# so docker and brew run as that user ($SUDO_USER), never as root. The server itself is the same Linux image as on a
# Linux host (linux/arm64 on Apple Silicon, linux/amd64 on Intel), DuckDB included.
as_user() { sudo -u "$SUDO_USER" -H "$@"; }
brew_bin() { local b; for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do [[ -x "$b" ]] && { echo "$b"; return 0; }; done; return 1; }
user_path() { echo "/opt/homebrew/bin:/usr/local/bin:/Applications/Docker.app/Contents/Resources/bin:/Applications/OrbStack.app/Contents/MacOS/xbin:$HOME_U/.orbstack/bin:/usr/bin:/bin:/usr/sbin:/sbin"; }
HOME_U=""
docker() {
  if [[ "$OS" == Darwin && $EUID -eq 0 ]]; then as_user env PATH="$(user_path)" docker "$@"; else command docker "$@"; fi
}
install_deps_mac() {
  HOME_U=$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}'); HOME_U="${HOME_U:-/Users/$SUDO_USER}"
  local brew; brew=$(brew_bin) || die "Homebrew is needed on macOS. Install it from https://brew.sh (as yourself, not with sudo), then run this again."
  info "Installing tools with Homebrew (jq, openssl@3, git)"
  as_user "$brew" install -q jq openssl@3 git >/dev/null || die "Homebrew could not install jq, openssl@3 and git"
  local ossl; ossl="$(as_user "$brew" --prefix openssl@3)/bin"; PATH="$ossl:$(dirname "$brew"):$PATH"; export PATH
  ok "Tools installed ($(openssl version | cut -d' ' -f1-2))"
  if docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; then ok "Docker is running ($(docker --version | cut -d, -f1))"; return; fi
  $SKIP_DOCKER_INSTALL && die "Docker is not running and --skip-docker-install was given. Start Docker Desktop, OrbStack or Colima and run this again."
  local pick="${OBS_MAC_DOCKER:-}"
  if [[ -z "$pick" ]]; then
    if [[ -d /Applications/Docker.app ]]; then pick=docker-desktop
    elif [[ -d /Applications/OrbStack.app ]]; then pick=orbstack
    elif $UNATTENDED; then pick=colima
    else
      echo "Docker is needed. Which one should be installed with Homebrew?"
      echo "  1) Colima (free, command line, starts at boot with this server; recommended for a server Mac)"
      echo "  2) OrbStack"
      echo "  3) Docker Desktop (needs a Docker subscription for larger companies)"
      ask "Choose" "1"; case "$REPLY" in 2) pick=orbstack ;; 3) pick=docker-desktop ;; *) pick=colima ;; esac
    fi
  fi
  case "$pick" in
    colima)
      as_user "$brew" install -q colima docker docker-compose >/dev/null || die "Homebrew could not install Colima"
      mkdir -p "$HOME_U/.docker"; chown "$SUDO_USER" "$HOME_U/.docker"
      as_user bash -c "cd ~ && f=.docker/config.json && { [[ -s \$f ]] || echo '{}' > \$f; } && jq --arg d \"$(as_user "$brew" --prefix)/lib/docker/cli-plugins\" '.cliPluginsExtraDirs = ((.cliPluginsExtraDirs // []) + [\$d] | unique)' \$f > \$f.tmp && mv \$f.tmp \$f"
      info "Starting Colima (sharing $INSTALL_DIR with the Docker VM)"
      as_user env PATH="$(user_path)" colima start --cpu 2 --memory 4 --mount "$INSTALL_DIR:w" --mount "$HOME_U:w" >/dev/null 2>&1 || die "Colima did not start. Try: colima start --mount $INSTALL_DIR:w" ;;
    orbstack) [[ -d /Applications/OrbStack.app ]] || as_user "$brew" install -q --cask orbstack >/dev/null || die "Homebrew could not install OrbStack"
      as_user open -a OrbStack || true ;;
    docker-desktop) [[ -d /Applications/Docker.app ]] || as_user "$brew" install -q --cask docker >/dev/null || die "Homebrew could not install Docker Desktop"
      as_user open -a Docker || true ;;
    *) die "OBS_MAC_DOCKER must be colima, orbstack or docker-desktop" ;;
  esac
  info "Waiting for Docker to start (up to 3 minutes; accept any first-start prompt it shows)"
  local i; for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 3; done
  docker info >/dev/null 2>&1 || die "Docker did not start. Open it once, finish its setup, and run this installer again."
  docker compose version >/dev/null 2>&1 || die "Docker is running but 'docker compose' is missing"
  ok "Docker is running ($pick)"
}
# Docker Desktop only shares some folders with its VM (/Users, /Volumes, /private, /tmp by default). Check that the
# installation folder can be mounted before starting anything.
check_mac_file_sharing() {
  [[ "$OS" == Darwin ]] || return 0
  if docker run --rm -v "$INSTALL_DIR/host:/x:ro" --entrypoint /bin/sh postgres:17 -c 'test -s /x/machine-id' >/dev/null 2>&1; then ok "Docker can read $INSTALL_DIR"; return 0; fi
  err "Docker cannot read $INSTALL_DIR."
  echo "  Docker Desktop: Settings > Resources > File sharing > add $INSTALL_DIR, Apply and restart."
  echo "  Colima:         colima stop && colima start --mount $INSTALL_DIR:w"
  echo "  OrbStack shares every folder; restart OrbStack if you see this."
  die "Share $INSTALL_DIR with Docker and run this installer again."
}

# ---------- files ----------
# 0.6.7.3: the signed release list covers every code file, so a file left over from another version (an older installer run
# over a newer install, or a folder from a failed install) makes the server stop with "TAMPERING DETECTED ... added file(s)".
# Before any code is copied in, the code folders are emptied so exactly the files of this release remain. Settings (.env),
# secrets, certificates, Desktop configs and data are not touched.
clear_stale_code() {
  local p; for p in src public migrations scripts client deploy release; do rm -rf "${INSTALL_DIR:?}/$p"; done
}
place_files() {
  local here="$SCRIPT_DIR"
  mkdir -p "$INSTALL_DIR"
  unlock_code_files
  if [[ -f "$here/docker-compose.yml" && -f "$here/package.json" ]]; then
    if [[ "$here" != "$INSTALL_DIR" ]]; then
      info "Copying server files to $INSTALL_DIR"
      clear_stale_code
      tar -C "$here" --exclude=node_modules --exclude=.git --exclude=secrets --exclude=certs --exclude=.env -cf - . | tar -C "$INSTALL_DIR" -xf -
    fi
  else
    # 0.6.7.2: the files of this installer's own release (tag v<version>), so the one-line install from a release URL
    # installs that release; before, it always took the newest code on main. main only if the tag cannot be found.
    info "Downloading server files for $INSTALLER_VERSION to $INSTALL_DIR"
    rm -rf "$INSTALL_DIR/src.tmp"
    if ! git -c advice.detachedHead=false clone -q --depth 1 --branch "v$INSTALLER_VERSION" "$SOURCE_REPO" "$INSTALL_DIR/src.tmp" >/dev/null 2>&1; then
      rm -rf "$INSTALL_DIR/src.tmp"
      warn "Release v$INSTALLER_VERSION was not found in $SOURCE_REPO; using the newest code on its main branch"
      git clone -q --depth 1 "$SOURCE_REPO" "$INSTALL_DIR/src.tmp" >/dev/null 2>&1 || die "Could not download $SOURCE_REPO"
    fi
    clear_stale_code
    cp -a "$INSTALL_DIR/src.tmp/." "$INSTALL_DIR/" && rm -rf "$INSTALL_DIR/src.tmp"
  fi
  mkdir -p "$INSTALL_DIR/secrets" "$INSTALL_DIR/certs/db" "$INSTALL_DIR/certs/https"
  # Host side: only root can enter secrets/. Inside the containers the files must be readable by the
  # postgres (uid 999) and node (uid 1000) users, so the files themselves are 644 behind a 700 directory.
  chmod 700 "$INSTALL_DIR/secrets"
  # macOS: Docker runs as the signed-in user, so that user owns the data folders (secrets stay 700, files 600/644)
  if [[ "$OS" == Darwin ]]; then chown -R "$SUDO_USER" "$INSTALL_DIR/secrets" "$INSTALL_DIR/certs"; fi
  write_mac_host_id
  ok "Files in place"
}

# ---------- tamper hardening of the installed code (0.6.5) ----------
# The code is owned by root and read-only; on Linux it is also marked immutable (chattr +i) where the file system allows,
# so even root has to remove that flag on purpose before changing a file. This installer removes and restores the flag
# around an upgrade. Secrets, certificates, settings and data stay writable. Every release also carries a signed list
# of file hashes that the server checks at start and every few minutes (docs/TAMPER.md).
CODE_PATHS=(src public migrations scripts client deploy release Dockerfile docker-compose.yml docker-compose.macos.yml package.json package-lock.json .env.example install-gt-edge-endpoint-manager.sh)
unlock_code_files() {
  [[ "$OS" == Linux ]] && command -v chattr >/dev/null 2>&1 || return 0
  local p; for p in "${CODE_PATHS[@]}"; do [[ -e "$INSTALL_DIR/$p" ]] && chattr -R -i "$INSTALL_DIR/$p" 2>/dev/null; done; return 0
}
lock_code_files() {
  local p n=0 grp=root; [[ "$OS" == Darwin ]] && grp=wheel
  for p in "${CODE_PATHS[@]}"; do
    [[ -e "$INSTALL_DIR/$p" ]] || continue
    chown -R "root:$grp" "$INSTALL_DIR/$p"; chmod -R a+rX,a-w "$INSTALL_DIR/$p"
  done
  chmod a+x "$INSTALL_DIR/install-gt-edge-endpoint-manager.sh" 2>/dev/null || true
  if [[ "$OS" == Linux ]] && command -v chattr >/dev/null 2>&1; then
    for p in "${CODE_PATHS[@]}"; do [[ -e "$INSTALL_DIR/$p" ]] && chattr -R +i "$INSTALL_DIR/$p" 2>/dev/null && n=$((n+1)); done
  fi
  if [[ $n -gt 0 ]]; then ok "Installed code is read-only and immutable (chattr +i)"; else ok "Installed code is owned by root and read-only"; fi
}

rand() { openssl rand -base64 "$1" | tr -d '\n/+=' | cut -c1-"$2"; }
write_secret() { local f="$INSTALL_DIR/secrets/$1"; ( umask 022; printf '%s' "$2" > "$f" ); chmod 644 "$f"; }
gen_secrets() {
  [[ -s "$INSTALL_DIR/secrets/pg_password" ]] || write_secret pg_password "$(rand 48 40)"
  [[ -s "$INSTALL_DIR/secrets/obs_admin_token" ]] || write_secret obs_admin_token "$(rand 48 40)"
  if [[ ! -s "$INSTALL_DIR/secrets/obs_encryption_keys" ]]; then
    write_secret obs_encryption_keys "k$(date +%Y%m%d):$(openssl rand -base64 32)"
    NEW_ENC_KEY=true
  fi
  # Backup encryption key (separate from the at-rest key) and the object storage credentials (filled in by setup_backup)
  if [[ ! -s "$INSTALL_DIR/secrets/backup_keys" ]]; then
    write_secret backup_keys "b$(date +%Y%m%d):$(openssl rand -base64 32)"
    NEW_BACKUP_KEY=true
  fi
  for f in backup_s3_access_key_id backup_s3_secret_access_key oidc_client_secret; do [[ -e "$INSTALL_DIR/secrets/$f" ]] || write_secret "$f" ""; done
  ok "Secrets generated (in $INSTALL_DIR/secrets, root only)"
}

# Private CA + server certificate for the database connection (app verifies it with verify-full, TLS 1.3 only).
gen_db_certs() {
  local d="$INSTALL_DIR/certs/db"
  [[ -s "$d/server.crt" ]] && { ok "Database TLS certificate already present"; return; }
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=GT Edge Endpoint Manager DB CA" -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null
  openssl req -newkey rsa:3072 -nodes -subj "/CN=db" -keyout "$d/server.key" -out "$d/server.csr" 2>/dev/null
  printf 'subjectAltName=DNS:db\nextendedKeyUsage=serverAuth\n' > "$d/ext.cnf"
  openssl x509 -req -in "$d/server.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 3650 -extfile "$d/ext.cnf" -out "$d/server.crt" 2>/dev/null
  rm -f "$d/server.csr" "$d/ext.cnf"; mv "$d/ca.key" "$INSTALL_DIR/secrets/db-ca.key"; chmod 600 "$INSTALL_DIR/secrets/db-ca.key"
  if [[ "$OS" == Darwin ]]; then chown -R "$SUDO_USER" "$d" "$INSTALL_DIR/secrets/db-ca.key"; chmod 600 "$d/server.key"   # copied in for postgres by docker-compose.macos.yml
  else chown 999:999 "$d/server.key"; chmod 600 "$d/server.key"; fi
  chmod 644 "$d/server.crt" "$d/ca.crt"
  ok "Database TLS certificate created (TLS 1.3, verified by the app)"
}

# ---------- encryption at rest: LUKS volume for PostgreSQL ----------
setup_encrypted_volume() {
  local choice="${OBS_ENCRYPT_VOLUME:-}"
  if [[ "$OS" == Darwin ]]; then
    echo ""; info "Encryption at rest"
    echo "  Record contents are always encrypted by the server (AES-256-GCM). On a Mac the database disk is protected by FileVault"
    echo "  (there is no LUKS volume on macOS)."
    if fdesetup status 2>/dev/null | grep -q "FileVault is On"; then ok "FileVault is on"; else warn "FileVault is off: turn it on in System Settings > Privacy & Security > FileVault"; fi
    return 0
  fi
  echo ""; info "Encryption at rest"
  echo "  Record contents are always encrypted by the server (AES-256-GCM)."
  echo "  You can also put the whole database on an encrypted disk volume (LUKS2)."
  echo "  If this machine already uses full-disk encryption, you can skip this."
  if [[ -z "$choice" ]]; then yesno "Create an encrypted volume for the database?" "y" && choice=yes || choice=no; fi
  [[ "$choice" == "yes" ]] || { warn "Skipping the encrypted volume (database files rely on the host disk's own encryption)"; return; }
  local img="$LIB_ROOT/$STACK_NAME/pgdata.img" mnt="$LIB_ROOT/$STACK_NAME/pgdata" keyf="$ETC_ROOT/$STACK_NAME/luks.key" name="$STACK_NAME-pgdata" size
  if mountpoint -q "$mnt"; then ok "Encrypted volume already mounted at $mnt"; OBS_PGDATA="$mnt/data"; return; fi
  ask "Size of the encrypted volume in GB" "${OBS_VOLUME_GB:-50}"; size="$REPLY"
  mkdir -p "$LIB_ROOT/$STACK_NAME" "$ETC_ROOT/$STACK_NAME" "$mnt"; chmod 700 "$ETC_ROOT/$STACK_NAME"
  [[ -f "$keyf" ]] || { ( umask 077; head -c 4096 /dev/urandom > "$keyf" ); chmod 400 "$keyf"; }
  if [[ ! -f "$img" ]]; then
    fallocate -l "${size}G" "$img"; chmod 600 "$img"
    cryptsetup luksFormat --type luks2 --batch-mode --key-file "$keyf" "$img"
    cryptsetup open --key-file "$keyf" "$img" "$name"
    mkfs.ext4 -q "/dev/mapper/$name"
  else
    cryptsetup status "$name" >/dev/null 2>&1 || cryptsetup open --key-file "$keyf" "$img" "$name"
  fi
  mount "/dev/mapper/$name" "$mnt"; mkdir -p "$mnt/data"
  grep -q "^$name " "$ETC_ROOT/crypttab" 2>/dev/null || echo "$name $img $keyf luks" >> "$ETC_ROOT/crypttab"
  grep -q " $mnt " "$ETC_ROOT/fstab" || echo "/dev/mapper/$name $mnt ext4 defaults,nofail 0 2" >> "$ETC_ROOT/fstab"
  OBS_PGDATA="$mnt/data"
  ok "Encrypted volume ready: $mnt (LUKS2, ${size} GB)"
  warn "The unlock key is in $keyf so the volume opens at boot. Keep a copy somewhere safe and offline;"
  warn "for stronger protection move it to a TPM or removable key and update /etc/crypttab (see docs/SECURITY.md)."
}

# ---------- Cloudflare ----------
cf() {  # cf METHOD PATH [JSON]  (token goes to curl via stdin config, never on the command line)
  local m="$1" p="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    printf 'header = "Authorization: Bearer %s"\n' "$CF_API_TOKEN" | curl -sS -K - -X "$m" "$CF_API$p" -H "Content-Type: application/json" --data "$body"
  else
    printf 'header = "Authorization: Bearer %s"\n' "$CF_API_TOKEN" | curl -sS -K - -X "$m" "$CF_API$p"
  fi
}
cf_ok() { jq -e '.success == true' >/dev/null <<<"$1"; }
cf_errors() { jq -r '[.errors[]? | "\(.code): \(.message)"] | join("; ")' <<<"$1"; }

setup_cloudflare() {
  echo ""; info "Cloudflare setup"
  echo "  You need a Cloudflare API token with these permissions:"
  echo "    Account > Cloudflare Tunnel > Edit"
  echo "    Zone > Zone > Read,  Zone > DNS > Edit"
  echo "    Zone > Zone Settings > Edit,  Zone > SSL and Certificates > Edit   (for the TLS 1.3 minimum)"
  echo "  Create it at dash.cloudflare.com > My Profile > API Tokens > Create Custom Token."
  echo "  The token is used only while this installer runs and is not saved."
  echo ""
  if [[ -z "${CF_API_TOKEN:-}" ]]; then
    $UNATTENDED && die "CF_API_TOKEN is required in unattended Cloudflare mode"
    read -r -s -p "Cloudflare API token: " CF_API_TOKEN; echo ""
  fi
  local r; r=$(cf GET /user/tokens/verify); cf_ok "$r" || die "Cloudflare did not accept the token: $(cf_errors "$r")"
  ok "Cloudflare token is valid"

  if [[ -z "${CF_ACCOUNT_ID:-}" ]]; then
    r=$(cf GET "/accounts?per_page=50"); cf_ok "$r" || die "Could not list accounts: $(cf_errors "$r")"
    local n; n=$(jq '.result | length' <<<"$r")
    if [[ "$n" == "1" ]]; then CF_ACCOUNT_ID=$(jq -r '.result[0].id' <<<"$r"); ok "Using account: $(jq -r '.result[0].name' <<<"$r")"
    else
      jq -r '.result | to_entries[] | "  \(.key + 1)) \(.value.name)  (\(.value.id))"' <<<"$r"
      ask "Choose the Cloudflare account (number) or paste an account ID" "1"
      if [[ "$REPLY" =~ ^[0-9]+$ ]]; then CF_ACCOUNT_ID=$(jq -r ".result[$((REPLY - 1))].id" <<<"$r"); else CF_ACCOUNT_ID="$REPLY"; fi
    fi
  fi
  [[ -n "$CF_ACCOUNT_ID" && "$CF_ACCOUNT_ID" != "null" ]] || die "No Cloudflare account selected"

  [[ -n "${OBS_HOSTNAME:-}" ]] || { ask "Public hostname for the server (for example obs.example.com)" ""; OBS_HOSTNAME="$REPLY"; }
  [[ "$OBS_HOSTNAME" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "That does not look like a hostname: $OBS_HOSTNAME"

  # Find the zone by walking up the hostname (obs.eu.example.com -> eu.example.com -> example.com).
  local h="$OBS_HOSTNAME" zone_id=""
  while [[ "$h" == *.* ]]; do
    r=$(cf GET "/zones?name=$h&account.id=$CF_ACCOUNT_ID")
    zone_id=$(jq -r '.result[0].id // empty' <<<"$r"); [[ -n "$zone_id" ]] && break
    h="${h#*.}"
  done
  [[ -n "$zone_id" ]] || die "No Cloudflare zone in this account covers $OBS_HOSTNAME"
  CF_ZONE_ID="$zone_id"; ok "Zone: $h"

  # Tunnel (reuse if it exists, so re-running the installer is safe).
  local tname="$STACK_NAME-${OBS_HOSTNAME//./-}" tid
  r=$(cf GET "/accounts/$CF_ACCOUNT_ID/cfd_tunnel?name=$tname&is_deleted=false")
  tid=$(jq -r '.result[0].id // empty' <<<"$r")
  if [[ -z "$tid" ]]; then
    r=$(cf POST "/accounts/$CF_ACCOUNT_ID/cfd_tunnel" "$(jq -nc --arg n "$tname" '{name:$n, config_src:"cloudflare"}')")
    cf_ok "$r" || die "Could not create the tunnel: $(cf_errors "$r")"
    tid=$(jq -r '.result.id' <<<"$r"); ok "Created Cloudflare Tunnel $tname"
  else ok "Reusing Cloudflare Tunnel $tname"; fi

  # Route the hostname to the app container. cloudflared adds X-Forwarded-Proto / CF-Connecting-IP.
  r=$(cf PUT "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$tid/configurations" "$(jq -nc --arg h "$OBS_HOSTNAME" '{config:{ingress:[{hostname:$h, service:"http://app:8088", originRequest:{}}, {service:"http_status:404"}]}}')")
  cf_ok "$r" || die "Could not configure the tunnel: $(cf_errors "$r")"
  ok "Tunnel routes https://$OBS_HOSTNAME to the server"

  # DNS: proxied CNAME to the tunnel.
  local target="$tid.cfargotunnel.com" rec
  r=$(cf GET "/zones/$CF_ZONE_ID/dns_records?name=$OBS_HOSTNAME")
  rec=$(jq -r '.result[0].id // empty' <<<"$r")
  local dns; dns=$(jq -nc --arg n "$OBS_HOSTNAME" --arg c "$target" '{type:"CNAME", name:$n, content:$c, proxied:true, comment:"GT Edge Endpoint Manager"}')
  if [[ -n "$rec" ]]; then r=$(cf PUT "/zones/$CF_ZONE_ID/dns_records/$rec" "$dns"); else r=$(cf POST "/zones/$CF_ZONE_ID/dns_records" "$dns"); fi
  cf_ok "$r" || die "Could not create the DNS record: $(cf_errors "$r")"
  ok "DNS record $OBS_HOSTNAME -> tunnel"

  # TLS 1.3 minimum: per-hostname first (only this hostname), else zone-wide with your OK.
  r=$(cf PUT "/zones/$CF_ZONE_ID/hostnames/settings/min_tls_version/$OBS_HOSTNAME" '{"value":"1.3"}')
  if cf_ok "$r"; then ok "Minimum TLS 1.3 set for $OBS_HOSTNAME"
  else
    warn "Could not set TLS 1.3 for just this hostname ($(cf_errors "$r"))."
    echo "  The alternative is the zone-wide setting, which applies to every hostname in $h."
    local zw="${CF_ZONE_WIDE_TLS13:-}"
    if [[ -z "$zw" ]]; then yesno "Set minimum TLS 1.3 for the whole zone $h?" "n" && zw=yes || zw=no; fi
    if [[ "$zw" == "yes" ]]; then
      r=$(cf PATCH "/zones/$CF_ZONE_ID/settings/min_tls_version" '{"value":"1.3"}'); cf_ok "$r" && ok "Zone minimum TLS set to 1.3" || warn "Zone setting failed: $(cf_errors "$r")"
    else
      warn "Set it later in Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version = 1.3. Desktop apps require TLS 1.3 on their side either way."
    fi
  fi
  r=$(cf PATCH "/zones/$CF_ZONE_ID/settings/tls_1_3" '{"value":"on"}'); cf_ok "$r" || warn "Could not confirm TLS 1.3 is enabled on the zone: $(cf_errors "$r")"
  r=$(cf PATCH "/zones/$CF_ZONE_ID/settings/always_use_https" '{"value":"on"}'); cf_ok "$r" || warn "Could not turn on Always Use HTTPS: $(cf_errors "$r")"

  # The tunnel run token is the one thing cloudflared needs on disk.
  r=$(cf GET "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$tid/token"); cf_ok "$r" || die "Could not get the tunnel token: $(cf_errors "$r")"
  ( umask 077; printf 'TUNNEL_TOKEN=%s\n' "$(jq -r '.result' <<<"$r")" > "$INSTALL_DIR/secrets/tunnel.env" )
  chmod 600 "$INSTALL_DIR/secrets/tunnel.env"
  unset CF_API_TOKEN
  PUBLIC_URL="https://$OBS_HOSTNAME"; TRUST_PROXY=true; BIND=127.0.0.1
  ok "Cloudflare ready. The API token has been forgotten."
}

# ---------- IP / LAN mode ----------
local_ip() { if [[ "$OS" == Darwin ]]; then ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true; else hostname -I 2>/dev/null | awk '{print $1}'; fi; }
now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }
setup_ip_mode() {
  echo ""; info "IP address / LAN mode (HTTPS with TLS 1.3, served directly)"
  local ip="${OBS_IP:-}"; [[ -n "$ip" ]] || { ask "IP address or DNS name Desktop apps will use" "$(local_ip)"; ip="$REPLY"; }
  local d="$INSTALL_DIR/certs/https"
  if [[ -n "${OBS_TLS_CERT_SRC:-}" ]] || ( ! $UNATTENDED && yesno "Do you have your own TLS certificate for $ip?" "n" ); then
    local c="${OBS_TLS_CERT_SRC:-}" k="${OBS_TLS_KEY_SRC:-}"
    [[ -n "$c" ]] || { ask "Path to certificate (PEM, full chain)" ""; c="$REPLY"; }
    [[ -n "$k" ]] || { ask "Path to private key (PEM)" ""; k="$REPLY"; }
    cp "$c" "$d/server.crt"; cp "$k" "$d/server.key"
  elif [[ ! -s "$d/server.crt" ]]; then
    local san; if [[ "$ip" =~ ^[0-9.]+$ || "$ip" == *:* ]]; then san="IP:$ip"; else san="DNS:$ip"; fi
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$ip" -addext "subjectAltName=$san" -addext "extendedKeyUsage=serverAuth" -keyout "$d/server.key" -out "$d/server.crt" 2>/dev/null
    warn "Created a self-signed certificate. In GT Edge Desktop, trust it by pasting its fingerprint:"
    openssl x509 -in "$d/server.crt" -noout -fingerprint -sha256 | sed 's/^/    /'
  fi
  chown 1000:1000 "$d/server.key"; chmod 600 "$d/server.key"; chmod 644 "$d/server.crt"
  local port="${SIDE_PORT:-8088}"
  PUBLIC_URL="https://$ip:$port"; TRUST_PROXY=false; BIND=0.0.0.0
  if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow "$port/tcp" >/dev/null && ok "Opened port $port in ufw"; fi
  ok "Server will listen on $PUBLIC_URL (TLS 1.3 only)"
}

# Scheduled backups to S3-compatible object storage. Optional: skip now and set it up in the web console setup guide.
# Values given here are written to .env and are then shown as fixed ("set by server") in the console.
# Sets BACKUP_ENV (lines for .env). Credentials go to secrets/ files, never to .env or the logs.
setup_backup() {
  BACKUP_ENV=()
  local prov="${OBS_BACKUP_PROVIDER:-}"
  if [[ -z "$prov" ]]; then
    $UNATTENDED && return 0
    echo ""; yesno "Set up object storage (archive and backups) here in the terminal? Choose n to do it in the web console setup guide." "n" || return 0
    echo "  1) AWS S3   2) Cloudflare R2   3) Backblaze B2   4) MinIO / other S3-compatible"
    ask "Choose" "3"; case "$REPLY" in 1) prov=s3 ;; 2) prov=r2 ;; 4) prov=minio ;; *) prov=b2 ;; esac
  fi
  case "$prov" in s3|r2|b2|minio) ;; *) die "OBS_BACKUP_PROVIDER must be s3, r2, b2 or minio" ;; esac
  local bucket="${OBS_BACKUP_BUCKET:-}" region="${OBS_BACKUP_REGION:-}" endpoint="${OBS_BACKUP_ENDPOINT:-}" r2acct="${OBS_BACKUP_R2_ACCOUNT_ID:-}"
  local kid="${OBS_BACKUP_KEY_ID:-}" akey="${OBS_BACKUP_APP_KEY:-}" sched="${OBS_BACKUP_SCHEDULE:-15 3 * * *}"
  if [[ -z "$bucket" ]]; then ask "Bucket name" ""; bucket="$REPLY"; fi
  [[ -n "$bucket" ]] || die "A bucket name is required for backups"
  case "$prov" in
    s3) [[ -n "$region" ]] || { ask "AWS region" "us-east-1"; region="$REPLY"; } ;;
    r2) [[ -n "$r2acct" || -n "$endpoint" ]] || { ask "Cloudflare account ID (for the R2 endpoint)" ""; r2acct="$REPLY"; } ;;
    b2) [[ -n "$region" || -n "$endpoint" ]] || { echo "  Backblaze B2: the region is in your bucket's endpoint, s3.<region>.backblazeb2.com (for example us-west-004)."; ask "Backblaze region" "us-west-004"; region="$REPLY"; } ;;
    minio) [[ -n "$endpoint" ]] || { ask "Endpoint URL (for example https://minio.example.com:9000)" ""; endpoint="$REPLY"; } ;;
  esac
  if [[ -z "$kid" ]]; then
    $UNATTENDED && die "OBS_BACKUP_KEY_ID and OBS_BACKUP_APP_KEY are required for unattended backup setup"
    local lbl="Access key ID"; [[ "$prov" == "b2" ]] && lbl="Backblaze keyID"
    read -r -p "$lbl: " kid
  fi
  if [[ -z "$akey" ]]; then
    local lbl="Secret access key"; [[ "$prov" == "b2" ]] && lbl="Backblaze applicationKey"
    read -r -s -p "$lbl: " akey; echo ""
  fi
  [[ -n "$kid" && -n "$akey" ]] || die "Backup credentials are required"
  write_secret backup_s3_access_key_id "$kid"; write_secret backup_s3_secret_access_key "$akey"
  BACKUP_ENV+=("OBS_BACKUP_ENABLED=true" "OBS_BACKUP_PROVIDER=$prov" "OBS_BACKUP_S3_BUCKET=$bucket" "OBS_BACKUP_SCHEDULE=$sched")
  [[ -n "$region" ]] && BACKUP_ENV+=("OBS_BACKUP_S3_REGION=$region")
  [[ -n "$endpoint" ]] && BACKUP_ENV+=("OBS_BACKUP_S3_ENDPOINT=$endpoint")
  [[ -n "$r2acct" ]] && BACKUP_ENV+=("OBS_BACKUP_R2_ACCOUNT_ID=$r2acct")
  [[ "$prov" == "minio" ]] && BACKUP_ENV+=("OBS_BACKUP_S3_PATH_STYLE=true")
  ok "Backups configured: $prov, bucket $bucket, schedule '$sched' (UTC). Test it in the web console > Backups."
  # Near-real-time streaming of every record to the same bucket as an Iceberg table (docs/SQL_ANALYTICS.md)
  local lake="${OBS_LAKE_ENABLED:-}"
  if $NO_AVX2; then lake=no; info "Streaming is off on this CPU (no AVX2)."; fi
  if [[ -z "$lake" ]]; then if $UNATTENDED; then lake=yes; else yesno "Also stream every record to this bucket every few seconds (lets local retention free disk space safely)?" "y" && lake=yes || lake=no; fi; fi
  case "$lake" in yes|true|1) BACKUP_ENV+=("OBS_LAKE_ENABLED=true" "OBS_LAKE_FLUSH_SECONDS=${OBS_LAKE_FLUSH_SECONDS:-5}"); ok "Streaming to object storage: on (every ${OBS_LAKE_FLUSH_SECONDS:-5} s)." ;; esac
}

write_env() {
  local env="$INSTALL_DIR/.env"
  [[ -f "$env" ]] && cp "$env" "$env.bak.$(date +%s)"
  cp "$INSTALL_DIR/.env.example" "$env"
  sed -i.tmp "s#^OBS_PUBLIC_URL=.*#OBS_PUBLIC_URL=$PUBLIC_URL#; s#^OBS_TRUST_PROXY=.*#OBS_TRUST_PROXY=$TRUST_PROXY#" "$env" && rm -f "$env.tmp"
  {
    echo ""; echo "# written by install-gt-edge-endpoint-manager.sh $INSTALLER_VERSION $(now_iso)"
    echo "COMPOSE_PROJECT_NAME=$STACK_NAME"
    # host binding: the file with this host's identity, mounted read-only into the app container
    echo "OBS_HOST_MACHINE_ID=$HOST_ID_FILE"
    [[ "$OS" == Darwin ]] && echo "COMPOSE_FILE=docker-compose.yml:docker-compose.macos.yml"
    # a migrated GT Log Server installation keeps its database volume (see migrate_legacy)
    [[ -n "${KEEP_PG_VOLUME:-}" ]] && echo "OBS_PG_VOLUME=$KEEP_PG_VOLUME"
    [[ -n "${KEEP_DREMIO_VOLUME:-}" ]] && echo "OBS_DREMIO_VOLUME=$KEEP_DREMIO_VOLUME"
    echo "OBS_BIND=$BIND"
    [[ -n "${SIDE_PORT:-}" ]] && echo "OBS_PUBLISHED_PORT=$SIDE_PORT"
    [[ -n "${OBS_PGDATA:-}" ]] && echo "OBS_PGDATA=$OBS_PGDATA"
    if [[ "$MODE" == "ip" ]]; then echo "OBS_TLS_CERT=/https/server.crt"; echo "OBS_TLS_KEY=/https/server.key"; fi
    if [[ ${#BACKUP_ENV[@]} -gt 0 ]]; then printf '%s\n' "${BACKUP_ENV[@]}"; fi
  } >> "$env"
  chmod 600 "$env"; [[ "$OS" == Darwin ]] && chown "$SUDO_USER" "$env"
  ok "Settings written to $env"
}

start_services() {
  cd "$INSTALL_DIR"
  local profile=(); [[ "$MODE" == "cloudflare" ]] && profile=(--profile cloudflare)
  PROFILE=("${profile[@]}"); PORT="${SIDE_PORT:-8088}"
  info "Building and starting (first run takes a few minutes)"
  docker compose "${profile[@]}" build -q
  docker compose "${profile[@]}" up -d
  wait_healthy "${profile[@]}"
}

# Waits for the app to answer /healthz. Probes from inside the container with scripts/healthcheck.js (https or http as
# the server is configured, certificate not verified because it only talks to itself). The 0.6.0 and 0.6.1 installers
# probed plain http with wget, which the image does not have, against a server that speaks https, so a working server was
# reported as unhealthy. 0.6.2: right probe, a longer wait (up to 5 minutes), and the real error is shown on failure.
wait_healthy() {
  local profile=("$@") out="" last="" i
  info "Waiting for the server to report healthy (up to 5 minutes)"
  for i in $(seq 1 100); do
    if out=$(docker compose "${profile[@]}" exec -T app node scripts/healthcheck.js 2>&1); then ok "Server is healthy"; return 0; fi
    last="$out"
    # a container that keeps stopping will not recover by waiting
    if [[ $i -gt 10 && -z "$(docker compose "${profile[@]}" ps --status running -q app 2>/dev/null)" ]]; then last="${last:+$last; }the app container is not running"; break; fi
    sleep 3
  done
  # second opinion from the host side, in case the probe inside the container is what is broken
  local port="${OBS_PUBLISHED_PORT:-$(sed -n "s/^OBS_PUBLISHED_PORT=//p" "$INSTALL_DIR/.env" 2>/dev/null | tail -1)}" host_out="" scheme=https
  port="${port:-8088}"
  [[ "$MODE" == "cloudflare" ]] && scheme=http
  if command -v curl >/dev/null; then
    if host_out=$(curl -ksS -m 8 "$scheme://127.0.0.1:$port/healthz" 2>&1) && grep -q '"ok":true' <<<"$host_out"; then
      ok "Server is healthy (checked from this machine: $scheme://127.0.0.1:$port/healthz)"; return 0
    fi
  fi
  echo ""; err "The server did not report healthy."
  echo "  Probe inside the container: ${last:-no output}"
  [[ -n "$host_out" ]] && echo "  Probe from this machine ($scheme://127.0.0.1:$port/healthz): $host_out"
  echo "  Container status:"; docker compose "${profile[@]}" ps 2>&1 | sed 's/^/    /' || true
  echo "  Last log lines:"; docker compose "${profile[@]}" logs --tail 50 app db 2>&1 | sed 's/^/    /' || true
  echo ""
  [[ "${WAIT_NO_DIE:-false}" == true ]] && return 1
  die "Install stopped. If the log above shows the server listening, run: curl -k $scheme://127.0.0.1:$port/healthz"
}

create_systemd_service() {
  if [[ "$OS" == Darwin ]]; then create_launchd_service; install_host_command; return; fi
  local prof=""; [[ "$MODE" == "cloudflare" ]] && prof="--profile cloudflare"
  # Hardened unit (0.6.5): the unit only drives docker compose; it cannot gain privileges and sees the file system
  # read-only except the installation folder. The containers have their own hardening (docker-compose.yml).
  cat > "$SYSTEMD_DIR/$SERVICE_NAME.service" <<UNIT
[Unit]
Description=$PRODUCT_NAME
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/docker compose $prof up -d
ExecStop=/usr/bin/docker compose $prof down
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR -/root/.docker
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$SYSTEMD_DIR/$SERVICE_NAME.service"
  systemctl daemon-reload; systemctl enable "$SERVICE_NAME.service" >/dev/null 2>&1
  ok "Starts automatically at boot ($SERVICE_NAME.service, hardened)"
  install_host_command
}

# macOS: a launchd daemon that starts the stack at boot as the Docker user, once Docker (or Colima) is up.
create_launchd_service() {
  local plist="$LAUNCHD_DIR/$LAUNCHD_LABEL.plist" log="$MAC_LOG_DIR"
  mkdir -p "$log"; chown "$SUDO_USER" "$log"
  cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LAUNCHD_LABEL</string>
  <key>UserName</key><string>$SUDO_USER</string>
  <key>WorkingDirectory</key><string>$INSTALL_DIR</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>$INSTALL_DIR/deploy/macos-start.sh</string><string>$MODE</string></array>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>$(user_path)</string><key>HOME</key><string>$HOME_U</string></dict>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>$log/start.log</string>
  <key>StandardErrorPath</key><string>$log/start.log</string>
</dict></plist>
PLIST
  chown root:wheel "$plist"; chmod 644 "$plist"
  launchctl bootout system "$plist" >/dev/null 2>&1 || true
  launchctl bootstrap system "$plist" >/dev/null 2>&1 || launchctl load -w "$plist" >/dev/null 2>&1 || warn "Could not load $plist; it loads at the next boot"
  ok "Starts automatically at boot (launchd $LAUNCHD_LABEL; log in $log)"
}

# sudo gt-edge-em <command>: the admin command line inside the app container (deployment, verify, list-users, ...)
install_host_command() {
  mkdir -p "$(dirname "$HOST_CMD")"
  cat > "$HOST_CMD" <<CMD
#!/usr/bin/env bash
# $PRODUCT_NAME admin command line (written by install-gt-edge-endpoint-manager.sh). Usage: sudo gt-edge-em <command>
set -euo pipefail
cd "$INSTALL_DIR"
if [[ "\$(uname -s)" == Darwin && \$EUID -eq 0 ]]; then exec sudo -u "${SUDO_USER:-root}" -H env PATH="$(user_path)" docker compose exec -T app node src/cli.js "\$@"; fi
exec docker compose exec -T app node src/cli.js "\$@"
CMD
  chmod 755 "$HOST_CMD"; chown root "$HOST_CMD" 2>/dev/null || true
  ok "Admin command: sudo gt-edge-em <command>"
  install_operator_menu
}

# 0.6.7.1: the operator menu, /usr/local/bin/endpoint-manager (deploy/endpoint-manager). One for the host: it finds every
# installation, so a side-by-side install replaces it with its own (same or newer) copy. A wipe leaves it in place.
install_operator_menu() {
  local src="$INSTALL_DIR/deploy/endpoint-manager" dst="$BIN_DIR/endpoint-manager"
  [[ -f "$src" ]] || src="$SCRIPT_DIR/deploy/endpoint-manager"
  [[ -f "$src" ]] || { warn "deploy/endpoint-manager is missing, so the endpoint-manager command was not installed"; return 0; }
  mkdir -p "$BIN_DIR"; cp "$src" "$dst.tmp" && chmod 755 "$dst.tmp" && mv -f "$dst.tmp" "$dst"; chown root "$dst" 2>/dev/null || true
  ok "Operator menu: type  endpoint-manager  (new install, upgrade with a version choice, wipe, validate and new super admin password, add a user)"
}

show_result() {
  echo ""; echo -e "${GREEN}================================================================${NC}"
  echo -e "${GREEN}  GT Edge Endpoint Manager is running${NC}"
  echo -e "${GREEN}================================================================${NC}"
  echo ""
  echo "  Web console and Desktop address:  $PUBLIC_URL"
  echo "  Desktop apps send to:             $PUBLIC_URL/v1/ingest  (HTTPS, TLS 1.3)"
  show_cert
  echo "  Easiest way to connect a Desktop app: console, Connect Desktop, Create Desktop config (or sudo ./install-gt-edge-endpoint-manager.sh --desktop-config)"
  echo ""
  if [[ "${ADMIN_SHOWN:-false}" == "true" ]]; then
    echo "  Next step: open $PUBLIC_URL and sign in as ${ADMIN_EMAIL:-the super admin} with the password shown above (shown once; scroll up)."
    echo "  Lost it? sudo ./install-gt-edge-endpoint-manager.sh --reset-admin"
  else
    echo "  Next step: open $PUBLIC_URL and sign in with your super admin account (new password: sudo ./install-gt-edge-endpoint-manager.sh --reset-admin)."
  fi
  echo "  The setup guide then walks you through object storage (with a connection test), streaming, encryption, backups,"
  echo "  more users, single sign-on and your first Desktop API key. Add users in Settings, or: sudo ./install-gt-edge-endpoint-manager.sh --add-user"
  echo "  Check everything any time:  sudo ./install-gt-edge-endpoint-manager.sh --validate"
  echo "  Operator menu any time:     endpoint-manager   (new install, upgrade with a version choice, wipe, validate and new super admin password, add a user)"
  echo ""
  echo "  Break-glass sign-in with the setup token (kept for emergencies): sudo cat $INSTALL_DIR/secrets/obs_admin_token"
  echo "  Restore from backup: docs/BACKUP.md"
  if [[ "${NEW_BACKUP_KEY:-false}" == "true" ]]; then
    warn "Back up $INSTALL_DIR/secrets/backup_keys separately from the backups themselves. Backups cannot be restored without it."
  fi
  if [[ "${NEW_ENC_KEY:-false}" == "true" ]]; then
    warn "Back up $INSTALL_DIR/secrets/obs_encryption_keys somewhere safe and separate from this server."
    warn "Without it, stored records cannot be read or verified. See docs/SECURITY.md."
  fi
}


# ---------- an installation that already exists: validate, super admin, users (0.6.2) ----------
# Reads what the installer wrote to .env so these actions work any time after the install.
load_install() {
  [[ -f "$INSTALL_DIR/.env" && -f "$INSTALL_DIR/docker-compose.yml" ]] || die "No installation found in $INSTALL_DIR. Run: sudo ./install-gt-edge-endpoint-manager.sh"
  names_for_stack "$(stack_of "$INSTALL_DIR")"
  local u; u=$(cat "$INSTALL_DIR/.env" "$INSTALL_DIR/secrets/sso.env" 2>/dev/null | sed -n 's/^OBS_PUBLIC_URL=//p' | tail -1 || true); [[ -n "$u" ]] && PUBLIC_URL="$u"
  [[ -e "$INSTALL_DIR/secrets/oidc_client_secret" ]] || write_secret oidc_client_secret ""
  if grep -q '^OBS_TLS_CERT=' "$INSTALL_DIR/.env"; then MODE=ip; else MODE=cloudflare; fi
  PROFILE=(); [[ "$MODE" == "cloudflare" ]] && PROFILE=(--profile cloudflare)
  PORT=$(sed -n 's/^OBS_PUBLISHED_PORT=//p' "$INSTALL_DIR/.env" | tail -1); PORT="${PORT:-8088}"
  cd "$INSTALL_DIR"
}
dc() { docker compose "${PROFILE[@]}" "$@"; }

VAL_PASS=0; VAL_FAIL=0; VAL_WARN=0
v_pass() { VAL_PASS=$((VAL_PASS+1)); echo -e "  ${GREEN}PASS${NC}  $1"; }
v_fail() { VAL_FAIL=$((VAL_FAIL+1)); echo -e "  ${RED}FAIL${NC}  $1"; [[ -n "${2:-}" ]] && echo -e "        $2"; return 0; }
v_warn() { VAL_WARN=$((VAL_WARN+1)); echo -e "  ${YELLOW}NOTE${NC}  $1"; }

sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
validate_integrity() {
  local out st m="$INSTALL_DIR/release/manifest.json" f want have bad=""
  out=$(dc exec -T app node scripts/release-manifest.js verify 2>/dev/null || true); st=$(jq -r '.state // empty' <<<"$out" 2>/dev/null || true)
  case "$st" in
    verified) v_pass "Code integrity verified: release $(jq -r .version <<<"$out"), $(jq -r .files <<<"$out") files, signed by GT Edge release key $(jq -r .signer <<<"$out")" ;;
    unsigned) v_warn "Code integrity cannot be verified: $(jq -r .reason <<<"$out")" ;;
    tampered) v_fail "TAMPERING DETECTED in the server code: $(jq -r .reason <<<"$out")" "Files: $(jq -r '[.changed[], .missing[], .added[]] | join(", ")' <<<"$out" | cut -c1-300). Reinstall from a signed release." ;;
    *) v_fail "Could not run the code integrity check" "$(echo "$out" | head -2)" ;;
  esac
  if [[ "$st" == verified && -s "$m" ]]; then
    while IFS=$'\t' read -r f want; do
      [[ -n "$f" ]] || continue
      have=$(sha256_of "$INSTALL_DIR/$f" 2>/dev/null || echo missing); [[ "$have" == "$want" ]] || bad="$bad $f"
    done < <(jq -r '.files | to_entries[] | select(.key | test("^(Dockerfile|docker-compose[^/]*\\.yml|install-gt-edge-endpoint-manager\\.sh|deploy/)")) | "\(.key)\t\(.value)"' "$m")
    if [[ -z "$bad" ]]; then v_pass "Installer and container definitions match the signed release"; else v_fail "Changed on this host:$bad" "Reinstall from a signed release"; fi
  fi
  if [[ "$OS" == Linux ]] && command -v lsattr >/dev/null 2>&1; then
    if lsattr -d "$INSTALL_DIR/src" 2>/dev/null | cut -d' ' -f1 | grep -q i; then v_pass "Installed code is immutable (chattr +i)"; else v_warn "Installed code is not marked immutable (file system without chattr support, or changed by hand)"; fi
  fi
  return 0
}

# Checks the installation end to end and can be rerun at any time: sudo ./install-gt-edge-endpoint-manager.sh --validate
# Exit code 0 when nothing failed. Prints no secrets.
validate_install() {
  VAL_PASS=0; VAL_FAIL=0; VAL_WARN=0
  echo ""; echo -e "${BLUE}Validating GT Edge Endpoint Manager ($INSTALL_DIR, ${MODE} mode, $PUBLIC_URL)${NC}"; echo ""
  local out code
  # 1 containers
  if [[ -n "$(dc ps --status running -q app 2>/dev/null)" ]]; then v_pass "App container is running"; else v_fail "App container is not running" "Look at: cd $INSTALL_DIR && docker compose logs --tail 50 app"; fi
  if [[ -n "$(dc ps --status running -q db 2>/dev/null)" ]]; then v_pass "Database container is running"; else v_fail "Database container is not running" "Look at: cd $INSTALL_DIR && docker compose logs --tail 50 db"; fi
  if [[ "$MODE" == "cloudflare" ]]; then
    if [[ -n "$(dc ps --status running -q cloudflared 2>/dev/null)" ]]; then v_pass "Cloudflare tunnel container is running"; else v_fail "Cloudflare tunnel container is not running" "cd $INSTALL_DIR && docker compose --profile cloudflare up -d"; fi
  fi
  # 2 database
  if out=$(dc exec -T db pg_isready -U obs -d obs -h 127.0.0.1 2>&1); then v_pass "Database accepts connections (PostgreSQL: $(echo "$out" | sed 's/^[^-]*- //'))"; else v_fail "Database is not reachable" "$out"; fi
  # 3 server health from inside the container, which also proves the app reaches its database over TLS
  if out=$(dc exec -T app node scripts/healthcheck.js 2>&1) && grep -q '"db":"up"' <<<"$out"; then v_pass "Server is healthy and connected to its database (inside the container)"; else v_fail "Server health check inside the container" "$out"; fi
  # 4 health over the real address, as a Desktop app or browser would see it
  local scheme=https curlopt=(-ksS -m 10 --tlsv1.3) url="$PUBLIC_URL"
  if [[ "$MODE" == "cloudflare" ]]; then url="http://127.0.0.1:$PORT"; scheme=http; curlopt=(-sS -m 10); fi
  if ! command -v curl >/dev/null; then v_warn "curl is not installed; skipping the checks from this machine"
  else
    if out=$(curl "${curlopt[@]}" "$url/healthz" 2>&1) && grep -q '"ok":true' <<<"$out"; then
      v_pass "$([[ $scheme == https ]] && echo "HTTPS (TLS 1.3, certificate not verified because it may be self-signed)" || echo "HTTP on this machine behind the tunnel"): $url/healthz answers ok"
    else v_fail "$url/healthz did not answer ok" "$out"; fi
    # 5 the ingest endpoint that Desktop apps use must answer; without a key it must refuse (401/403), not be missing or broken
    code=$(curl "${curlopt[@]}" -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "$url/v1/ingest" 2>/dev/null || true)
    case "$code" in 400|401|403|422) v_pass "Ingest endpoint $PUBLIC_URL/v1/ingest responds (HTTP $code without a key, as it should)" ;;
      000|"") v_fail "Ingest endpoint did not answer" "Could not connect to $url/v1/ingest" ;;
      *) v_fail "Ingest endpoint answered HTTP $code" "Expected 401 without an API key" ;; esac
    if out=$(curl "${curlopt[@]}" "$url/v1/info" 2>&1) && grep -q '"product"' <<<"$out"; then v_pass "Server identifies itself: $(echo "$out" | jq -r '"\(.product) \(.version)"' 2>/dev/null || echo ok)"; else v_fail "/v1/info did not answer" "$out"; fi
  fi
  # 6 certificates
  local crt="$INSTALL_DIR/certs/https/server.crt"
  if [[ "$MODE" == "ip" ]]; then
    if [[ -s "$crt" ]] && openssl x509 -in "$crt" -noout >/dev/null 2>&1; then
      local exp; exp=$(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2)
      if openssl x509 -in "$crt" -noout -checkend 0 >/dev/null; then
        if openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null; then v_pass "HTTPS certificate present, valid until $exp, SHA-256 $(cert_fp "$crt")"; else v_warn "HTTPS certificate expires soon ($exp). Replace it before then."; fi
      else v_fail "HTTPS certificate has expired ($exp)" "Put a new server.crt and server.key in $INSTALL_DIR/certs/https and run: docker compose up -d"; fi
    else v_fail "HTTPS certificate is missing or unreadable" "$crt"; fi
  fi
  if [[ -s "$INSTALL_DIR/certs/db/server.crt" && -s "$INSTALL_DIR/certs/db/ca.crt" ]]; then v_pass "Database TLS certificate present"; else v_fail "Database TLS certificate is missing" "$INSTALL_DIR/certs/db"; fi
  # 7 firewall
  if [[ "$MODE" == "ip" ]]; then
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
      if ufw status | grep -Eq "(^|[^0-9])$PORT(/tcp)?[[:space:]]+ALLOW"; then v_pass "Firewall (ufw) allows port $PORT"; else v_fail "Firewall (ufw) is on and does not allow port $PORT" "Run: sudo ufw allow $PORT/tcp"; fi
    else v_pass "Firewall: ufw is not active here, so it is not blocking port $PORT"; fi
  fi
  # 8 encrypted volume, when one was created
  local pgdata; pgdata=$(sed -n 's/^OBS_PGDATA=//p' "$INSTALL_DIR/.env" | tail -1)
  if [[ -n "$pgdata" ]]; then
    if mountpoint -q "$(dirname "$pgdata")"; then v_pass "Encrypted database volume is mounted ($(dirname "$pgdata"))"; else v_fail "Encrypted database volume is not mounted" "$(dirname "$pgdata")"; fi
  else v_warn "The database is not on a separate encrypted volume (the host disk's own encryption applies)"; fi
  # 9 secrets and the super admin
  local f miss=""; for f in pg_password obs_admin_token obs_encryption_keys backup_keys; do [[ -s "$INSTALL_DIR/secrets/$f" ]] || miss="$miss $f"; done
  if [[ -z "$miss" ]]; then v_pass "Secrets present (database password, setup token, encryption keys)"; else v_fail "Missing secret files:$miss" "$INSTALL_DIR/secrets"; fi
  if out=$(dc exec -T app node src/cli.js list-users 2>&1); then
    if grep -Eq $'\tadmin\tactive\tpassword\t' <<<"$out"; then v_pass "A super admin account exists ($(grep -Ec $'\tactive\t' <<<"$out") active user(s) in total)"
    else v_fail "No active super admin with a password" "Run: sudo ./install-gt-edge-endpoint-manager.sh --reset-admin"; fi
  else v_fail "Could not list users" "$out"; fi
  # 10 deployment country lock and host binding (0.6.4)
  if out=$(dc exec -T app node src/cli.js deployment 2>&1) && grep -q '"locked"' <<<"$out"; then
    if grep -q '"locked":true' <<<"$out"; then
      if grep -q '"matches":true' <<<"$out" && grep -q '"signed":true' <<<"$out"; then v_pass "Deployment country locked: $(echo "$out" | jq -r '"\(.countryName) (\(.modeLabel)), bound to this host, since \(.lockedAt)"' 2>/dev/null || echo yes). It can never be changed."
      else v_fail "Deployment lock does not match this host or its signature" "The server refuses to run here. A server cannot be moved: install a new one and restore a backup into it."; fi
    else v_warn "Deployment country is not locked yet. Sign in to the console as the super admin and finish Settings, Deployment country."; fi
  else v_fail "Could not read the deployment lock" "$out"; fi
  # 10b code integrity (0.6.5): the server checks its own files against the signed release manifest; this checks the
  # installer and container definitions on the host against the same manifest, and the install folder's hardening
  validate_integrity
  # 11 audit chain
  if out=$(dc exec -T app node src/cli.js verify 2>&1) && grep -q '"ok": true' <<<"$out"; then v_pass "Audit hash chain verifies ($(echo "$out" | sed -n 's/.*"checked": \([0-9]*\).*/\1/p') records)"; else v_fail "Audit hash chain check failed" "$(echo "$out" | head -3)"; fi
  echo ""
  if [[ $VAL_FAIL -eq 0 ]]; then echo -e "${GREEN}All checks passed${NC} ($VAL_PASS passed, $VAL_WARN note(s)). Run again any time: sudo ./install-gt-edge-endpoint-manager.sh --validate"; return 0; fi
  echo -e "${RED}$VAL_FAIL check(s) failed${NC} ($VAL_PASS passed). Fix the items above and run: sudo ./install-gt-edge-endpoint-manager.sh --validate"; return 1
}

# Shows a one-time secret on this terminal only. It is written to /dev/tty, so it is not in a redirected install log or in
# a transcript of stdout. With no terminal (unattended runs) it goes to a root-only file and the file name is printed.
show_once() {  # show_once "<label>" "<secret>"
  if { : >/dev/tty; } 2>/dev/null; then printf '%s\n' "$1" >/dev/tty; return 0; fi
  local f="$INSTALL_DIR/secrets/first-admin-password.txt"; ( umask 077; printf '%s\n' "$2" > "$f" ); chmod 600 "$f"
  echo "  No terminal to show it on. Saved, readable by root only, in: $f  (delete it after you have signed in)"
}

# Creates the super admin if there is none; with reset (--reset-admin, --validate-and-reset-admin) sets a new password. The
# server generates the password, stores only a scrypt hash, and the installer prints it once. Nothing is written to a log or
# the audit trail. 0.6.6: an account that exists but cannot sign in is handled instead of reported as fine: a disabled or
# waiting account is enabled again, and an account with another role is never changed (choose another email).
setup_admin() {  # setup_admin [email]
  local email="${1:-${OBS_ADMIN_EMAIL:-}}" out pw users row status role
  users=$(dc exec -T app node src/cli.js list-users 2>/dev/null || true)
  if [[ -z "$email" ]]; then
    email=$(awk -F'\t' '$2=="admin" && $3=="active" && $4=="password" {print $1; exit}' <<<"$users")
    [[ -n "$email" ]] || email=$(awk -F'\t' '$2=="admin" {print $1; exit}' <<<"$users")
    if [[ -z "$email" ]]; then
      echo ""; echo "  Super admin sign-in. Use the email you will sign in with; a real company address also lets single sign-on match it later."
      ask "Super admin email" "admin@gt-edge-em.local"; email="$REPLY"
    fi
  fi
  email="${email,,}"
  row=$(awk -F'\t' -v e="$email" 'tolower($1)==e {print; exit}' <<<"$users")
  if [[ -n "$row" ]]; then
    role=$(cut -f2 <<<"$row"); status=$(cut -f3 <<<"$row")
    [[ "$role" == admin ]] || die "$email exists with the role $role, not as a super admin, so nothing was changed. Use another email: --reset-admin <email>"
    if [[ "$status" != active ]]; then dc exec -T app node src/cli.js enable-user "$email" >/dev/null 2>&1 || die "Could not enable $email"; info "$email was $status; it is enabled again"; ACTION=reset-admin; fi
  fi
  if [[ "${ACTION:-}" == "reset-admin" || "${ACTION:-}" == "validate-admin" ]]; then
    out=$(dc exec -T app node src/cli.js reset-password "$email" 2>&1) || { if grep -q 'no such user' <<<"$out"; then out=$(dc exec -T app node src/cli.js ensure-admin "$email" 2>&1) || die "Could not create the super admin: $out"; else die "Could not reset the password: $out"; fi; }
  else
    out=$(dc exec -T app node src/cli.js ensure-admin "$email" 2>&1) || die "Could not create the super admin: $out"
  fi
  pw=$(sed -n 's/^PASSWORD //p' <<<"$out")
  if [[ -z "$pw" ]]; then ok "Super admin already exists: $email (password unchanged). To set a new one: sudo ./install-gt-edge-endpoint-manager.sh --reset-admin"; ADMIN_SHOWN=false; return 0; fi
  ADMIN_SHOWN=true; ADMIN_EMAIL="$email"
  show_once "$(printf '\n  ================ SUPER ADMIN LOGIN (shown once) ================\n    Address:   %s\n    Username:  %s\n    Password:  %s\n    You will be asked to choose a new password at first sign-in.\n  ================================================================\n' "$PUBLIC_URL" "$email" "$pw")" "$pw"
  ok "Super admin ready: $email (the password is stored only as a hash in the database)"
}

add_user_cli() {
  local email="${ACTION_ARGS[0]:-}" role="${ACTION_ARGS[1]:-}" name="${ACTION_ARGS[2]:-}"
  [[ -n "$email" ]] || { ask "Email of the new user" ""; email="$REPLY"; }
  [[ -n "$name" || -n "${ACTION_ARGS[1]:-}" ]] || ! is_interactive || { ask "Full name (optional)" ""; name="$REPLY"; }
  [[ -n "$role" ]] || { ask "Role: admin (manages the server and users), auditor (read, search, export), security (events and access logs)" "auditor"; role="$REPLY"; }
  local out; out=$(dc exec -T app node src/cli.js add-user "$email" "$role" ${name:+"$name"} 2>&1) || die "Could not add the user: $out"
  local pw; pw=$(sed -n 's/^PASSWORD //p' <<<"$out")
  show_once "$(printf '\n  ================ NEW USER (shown once) ================\n    Address:   %s\n    Username:  %s   (role: %s)\n    Password:  %s\n    They choose a new password at first sign-in.\n  =======================================================\n' "$PUBLIC_URL" "$email" "$role" "$pw")" "$pw"
  ok "Added $email as $role"
}

# SHA-256 fingerprint of the HTTPS certificate, as Desktop shows it (0.6.3)
cert_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }
show_cert() {
  local crt="$INSTALL_DIR/certs/https/server.crt"
  [[ "$MODE" == "ip" && -s "$crt" ]] || return 0
  echo "  HTTPS certificate (compare it with what GT Edge Desktop shows):"
  echo "    SHA-256:  $(cert_fp "$crt")"
  echo "    Subject:  $(openssl x509 -in "$crt" -noout -subject 2>/dev/null | sed 's/^subject= *//')"
  echo "    Valid to: $(openssl x509 -in "$crt" -noout -enddate 2>/dev/null | cut -d= -f2)"
}

# Encrypted, signed config file for GT Edge Desktop (no API key inside: a one-time enrollment code). Saved root-only in
# $INSTALL_DIR/desktop-configs; a generated passphrase is shown once on this terminal. docs/DESKTOP_CONFIG.md
desktop_config_cli() {
  local label="${ACTION_ARGS[0]:-}" days="${ACTION_ARGS[1]:-7}" out pw dir="$INSTALL_DIR/desktop-configs" name gen
  [[ -n "$label" ]] || { ask "Who or which computer is the config for" ""; label="$REPLY"; }
  [[ -n "$label" ]] || die "A label is required"
  [[ "$days" =~ ^[0-9]+$ && $days -ge 1 && $days -le 30 ]] || die "Days must be 1 to 30"
  pw="${GTEM_CONFIG_PASSPHRASE:-}"
  if [[ -z "$pw" ]] && ! $UNATTENDED; then read -r -s -p "Passphrase (at least 12 characters; press Enter to generate one): " pw; echo ""; fi
  # the passphrase goes on stdin, never on a command line
  out=$(printf '%s' "$pw" | dc exec -T app node src/cli.js desktop-config "$label" "$days" --passphrase-stdin ${REQUIRE_SEND:+--require-send} 2>&1) || die "Could not create the config: $out"
  pw=""
  mkdir -p "$dir"; chmod 700 "$dir"
  name=$(jq -r .fileName <<<"$out"); ( umask 077; jq -r .file <<<"$out" > "$dir/$name" ); chmod 600 "$dir/$name"
  ok "Desktop config saved: $dir/$name (valid until $(jq -r .expires <<<"$out"), works once)"
  gen=$(jq -r '.passphrase // empty' <<<"$out")
  if [[ -n "$gen" ]]; then show_once "$(printf '\n  ================ DESKTOP CONFIG PASSPHRASE (shown once) ================\n    File:        %s\n    Passphrase:  %s\n    Send the file, and tell the passphrase separately (phone or in person).\n  =========================================================================\n' "$dir/$name" "$gen")" "$gen"; else echo "  Passphrase: the one you typed."; fi
  echo "  In GT Edge Desktop: Observability, GT Edge Endpoint Manager, Import config."
}

# Google Workspace (or other OpenID Connect) sign-in for the web console (0.6.3). Settings go to secrets/sso.env and the
# client secret to secrets/oidc_client_secret (root-only directory); the installer keeps both when it is run again.
# Never creates anything at Google: you create the OAuth client and paste its ID and secret here.
configure_sso() {
  local host cur_host domain cid csec issuer="${OBS_OIDC_ISSUER:-https://accounts.google.com}" pname="${OBS_OIDC_PROVIDER_NAME:-Google Workspace}" port url d="$INSTALL_DIR/certs/https" def_host
  cur_host=$(sed -E 's#^https://([^/:]+).*#\1#' <<<"$PUBLIC_URL")
  echo ""; info "Single sign-on with Google Workspace"
  echo "  Google only accepts a host name that ends in a public domain (like logs.gtedge.ai), not an IP address."
  echo "  Point that name at this server in your DNS (an internal DNS record is fine) before you sign in."
  def_host="${OBS_SSO_HOSTNAME:-}"; [[ -z "$def_host" && ! "$cur_host" =~ ^[0-9.]+$ ]] && def_host="$cur_host"
  ask "Host name for this server" "${def_host:-logs.gtedge.ai}"; host="${REPLY,,}"
  [[ "$host" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ && ! "$host" =~ ^[0-9.]+$ ]] || die "\"$host\" is not a host name Google accepts (it needs a public domain such as .ai or .com, not an IP address)"
  if [[ "$MODE" == "ip" ]]; then port=":$(pu=${PUBLIC_URL##*:}; if [[ "$pu" =~ ^[0-9]+$ ]]; then echo "$pu"; else echo "${PORT:-8088}"; fi)"; else port=""; fi
  url="https://$host$port"
  if [[ "$MODE" == "ip" ]]; then
    if ! openssl x509 -in "$d/server.crt" -noout -checkhost "$host" 2>/dev/null | grep -q "does match"; then
      echo "  The HTTPS certificate does not cover $host yet."
      if yesno "Create a new self-signed certificate for $host (it also keeps $cur_host)? Desktop apps then need the new fingerprint." "y"; then
        local san="DNS:$host" ts; ts=$(date +%s)
        if [[ "$cur_host" =~ ^[0-9.]+$ ]]; then san="$san,IP:$cur_host"; elif [[ -n "$cur_host" && "$cur_host" != "$host" ]]; then san="$san,DNS:$cur_host"; fi
        if [[ -s "$d/server.crt" ]]; then cp -p "$d/server.crt" "$d/server.crt.bak.$ts"; cp -p "$d/server.key" "$d/server.key.bak.$ts"; fi
        openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$host" -addext "subjectAltName=$san" -addext "extendedKeyUsage=serverAuth" -keyout "$d/server.key" -out "$d/server.crt" 2>/dev/null
        chown 1000:1000 "$d/server.key"; chmod 600 "$d/server.key"; chmod 644 "$d/server.crt"
        ok "New certificate for $host (and $cur_host). SHA-256: $(cert_fp "$d/server.crt")"
      else
        local c k; ask "Path to your certificate for $host (PEM, full chain)" ""; c="$REPLY"; ask "Path to its private key (PEM)" ""; k="$REPLY"
        [[ -s "$c" && -s "$k" ]] || die "Certificate or key file not found"
        cp "$c" "$d/server.crt"; cp "$k" "$d/server.key"; chown 1000:1000 "$d/server.key"; chmod 600 "$d/server.key"; chmod 644 "$d/server.crt"
      fi
    else ok "The HTTPS certificate already covers $host"; fi
  fi
  echo ""
  echo "  In Google Cloud console (APIs & Services, Credentials, Create credentials, OAuth client ID, type Web application)"
  echo "  add exactly this Authorized redirect URI:"
  echo ""
  echo "      $url/auth/oidc/callback"
  echo ""
  echo "  (Set the OAuth consent screen to Internal so only your Workspace accounts can use it.)"
  cid="${OBS_OIDC_CLIENT_ID:-}"; [[ -n "$cid" ]] || { ask "Client ID (ends in .apps.googleusercontent.com)" ""; cid="$REPLY"; }
  [[ "$cid" =~ ^[A-Za-z0-9._-]+$ ]] || die "That does not look like a client ID"
  csec="${OBS_OIDC_CLIENT_SECRET:-}"; if [[ -z "$csec" ]]; then read -r -s -p "Client secret (not shown): " csec; echo ""; fi
  [[ -n "$csec" ]] || die "The client secret is required"
  domain="${OBS_SSO_DOMAIN:-}"; [[ -n "$domain" ]] || { ask "Allowed email domain" "gtedge.ai"; domain="${REPLY,,}"; }
  [[ "$domain" =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]] || die "\"$domain\" is not a domain"
  write_secret oidc_client_secret "$csec"; csec=""
  ( umask 077; {
    echo "# written by install-gt-edge-endpoint-manager.sh --configure-sso $(now_iso). The client secret is in secrets/oidc_client_secret."
    echo "OBS_PUBLIC_URL=$url"
    echo "OBS_OIDC_ISSUER=$issuer"
    echo "OBS_OIDC_CLIENT_ID=$cid"
    echo "OBS_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret"
    echo "OBS_OIDC_PROVIDER_NAME=$pname"
    echo "OBS_OIDC_ALLOWED_DOMAINS=$domain"
    echo "OBS_OIDC_DOMAIN_ROLE=approval"
  } > "$INSTALL_DIR/secrets/sso.env" ); chmod 600 "$INSTALL_DIR/secrets/sso.env"
  PUBLIC_URL="$url"
  ok "Single sign-on settings saved (secrets/sso.env, secret in secrets/oidc_client_secret, root only)"
  info "Restarting the server with the new settings"
  dc up -d >/dev/null 2>&1 || dc up -d
  wait_healthy "${PROFILE[@]}"
  echo ""
  ok "Google sign-in is on: open $url and press \"Sign in with $pname\"."
  echo "  People from $domain who are not users yet are added as \"waiting for approval\" on their first sign-in."
  echo "  Approve them in Settings, Users and roles (choose the role, press Approve). The super admin password and the"
  echo "  setup token keep working as emergency sign-ins."
  show_cert
}

# ---------- one-time migration from GT Log Server (0.6.5) ----------
# No compatibility layer, but nobody is stranded. A GT Log Server installation (/opt/gt-log, or /opt/gt-obs from
# before 0.5) is moved once: old service stopped, secrets / certificates / Desktop configs / settings moved, the same
# database (volume or encrypted LUKS volume) reused, the Deployment country lock and host binding kept as they are (they
# live in the database and the host's machine ID does not change), old service and command removed. A database dump is
# taken first, and if the new service does not come up healthy everything is put back and the old one restarted.
legacy_env() { sed -n "s/^$1=//p" "$LEGACY_DIR/.env" 2>/dev/null | tail -1; }
migrate_legacy() {
  local old="$LEGACY_DIR" old_stack ts dump moved=() x
  [[ -f "$old/.env" && -f "$old/docker-compose.yml" ]] || die "No GT Log Server installation in $old"
  [[ ! -f "$INSTALL_DIR/.env" ]] || die "$INSTALL_DIR already has an installation; nothing to migrate into"
  old_stack=$(legacy_env COMPOSE_PROJECT_NAME); [[ -n "$old_stack" ]] || old_stack=gt-obs
  ts=$(date +%Y%m%d-%H%M%S)
  echo ""; info "GT Log Server installation found in $old (compose project $old_stack)"
  echo "  It will be migrated once to $PRODUCT_NAME in $INSTALL_DIR:"
  echo "    1. a database dump is saved to $MIGRATION_BACKUP_DIR (root only) as a safety copy"
  echo "    2. the old service stops (your data stays where it is)"
  echo "    3. secrets, certificates, Desktop configs and settings move to $INSTALL_DIR"
  echo "    4. the new service starts on the same database: users, records, audit trail, keys, the Deployment country lock"
  echo "       and the host binding are kept as they are"
  echo "    5. the old service, its boot unit and the old code are removed (the old folder is kept as $old.migrated-$ts"
  echo "       without secrets until you delete it)"
  echo "  Paired GT Edge Desktop apps keep working: same address, same API keys, same certificate."
  if ! $MIGRATE; then
    $UNATTENDED && [[ ! "${OBS_MIGRATE:-}" =~ ^(yes|true|1)$ ]] && die "Unattended: add --migrate (or OBS_MIGRATE=yes) to migrate $old"
    $UNATTENDED || yesno "Migrate now?" "y" || die "Not migrated. Nothing was changed. Run again with --upgrade when ready (or --new-install to put $PRODUCT_NAME next to GT Log Server on another port)."
  fi
  check_root; check_os; check_resources; check_cpu; check_machine_id
  [[ "$OS" == Darwin ]] && die "GT Log Server never ran on macOS; nothing to migrate"
  command -v docker >/dev/null || die "Docker is not installed"
  local prof=(--profile cloudflare --profile dremio)
  # 0. what the old server says about its lock, to compare afterwards
  local before=""; before=$( (cd "$old" && docker compose -p "$old_stack" exec -T app node src/cli.js deployment 2>/dev/null) | jq -c '{locked, country, mode, serverId, host}' 2>/dev/null || true)
  [[ -n "$before" ]] && info "Deployment before: $before"
  # 1. safety dump
  mkdir -p "$MIGRATION_BACKUP_DIR"; chmod 700 "$MIGRATION_BACKUP_DIR"; dump="$MIGRATION_BACKUP_DIR/pre-migration-$ts.sql.gz"
  if (cd "$old" && docker compose -p "$old_stack" exec -T db pg_dump -U obs -d obs) | gzip > "$dump" && [[ -s "$dump" ]]; then
    chmod 600 "$dump"; ok "Database dump saved: $dump ($(du -h "$dump" | cut -f1); record contents in it stay encrypted)"
  else rm -f "$dump"; yesno "The database dump failed (is the old server running?). Continue without it?" "n" || die "Stopped before changing anything"; fi
  # 2. stop the old service; volumes are never removed
  local unit; for unit in gt-log.service gt-obs.service; do systemctl disable --now "$unit" >/dev/null 2>&1 || true; done
  (cd "$old" && docker compose -p "$old_stack" "${prof[@]}" down --remove-orphans >/dev/null 2>&1) || true
  ok "Old service stopped"
  # 3. new code, then move what belongs to this server
  place_files
  for x in secrets certs desktop-configs; do
    [[ -e "$old/$x" ]] || continue
    if [[ "$x" == secrets || "$x" == certs ]]; then rm -rf "${INSTALL_DIR:?}/$x"; fi
    mv "$old/$x" "$INSTALL_DIR/$x"; moved+=("$x")
  done
  chmod 700 "$INSTALL_DIR/secrets"
  KEEP_PG_VOLUME=""; KEEP_DREMIO_VOLUME=""
  if [[ -z "$(legacy_env OBS_PGDATA)" ]]; then docker volume inspect "${old_stack}_pgdata" >/dev/null 2>&1 && KEEP_PG_VOLUME="${old_stack}_pgdata"; fi
  docker volume inspect "${old_stack}_dremio" >/dev/null 2>&1 && KEEP_DREMIO_VOLUME="${old_stack}_dremio"
  # settings: the old .env as it is, with the new project name, the kept volumes and the host identity file
  {
    grep -v -E '^(COMPOSE_PROJECT_NAME|OBS_PG_VOLUME|OBS_DREMIO_VOLUME|OBS_HOST_MACHINE_ID)=' "$old/.env"
    echo ""; echo "# migrated from GT Log Server ($old, project $old_stack) by install-gt-edge-endpoint-manager.sh $INSTALLER_VERSION $(now_iso)"
    echo "COMPOSE_PROJECT_NAME=$STACK_NAME"
    echo "OBS_HOST_MACHINE_ID=$HOST_ID_FILE"
    [[ -n "$KEEP_PG_VOLUME" ]] && echo "OBS_PG_VOLUME=$KEEP_PG_VOLUME"
    [[ -n "$KEEP_DREMIO_VOLUME" ]] && echo "OBS_DREMIO_VOLUME=$KEEP_DREMIO_VOLUME"
    true
  } > "$INSTALL_DIR/.env"; chmod 600 "$INSTALL_DIR/.env"
  ok "Settings, secrets and certificates moved (${moved[*]:-nothing}; database: ${KEEP_PG_VOLUME:-$(legacy_env OBS_PGDATA)})"
  # 4. start the new service on the same data
  load_install; PORT="${PORT:-8088}"
  info "Building and starting $PRODUCT_NAME"
  if ! { dc build -q && dc up -d && WAIT_NO_DIE=true wait_healthy "${PROFILE[@]}"; }; then
    err "The new service did not come up healthy. Putting GT Log Server back."
    dc down >/dev/null 2>&1 || true
    for x in "${moved[@]}"; do rm -rf "${old:?}/$x"; mv "$INSTALL_DIR/$x" "$old/$x"; done
    rm -f "$INSTALL_DIR/.env"
    (cd "$old" && docker compose -p "$old_stack" "${PROFILE[@]}" up -d) >/dev/null 2>&1 || true
    for unit in gt-log.service gt-obs.service; do [[ -f "$SYSTEMD_DIR/$unit" ]] && systemctl enable --now "$unit" >/dev/null 2>&1; done
    die "Migration rolled back; GT Edge Endpoint Manager is running again from $old. The dump is in $MIGRATION_BACKUP_DIR. Send the output above to GT Edge support."
  fi
  local after=""; after=$(dc exec -T app node src/cli.js deployment 2>/dev/null | jq -c '{locked, country, mode, serverId, host}' 2>/dev/null || true)
  [[ -n "$after" ]] && info "Deployment after:  $after"
  if [[ -n "$before" && "$before" != "$after" ]]; then warn "The Deployment country lock reads differently after the move (before $before, after $after). Check: sudo gt-edge-em deployment"; else ok "Deployment country lock and host binding kept"; fi
  dc exec -T app node src/cli.js record-migration --from "$old" --stack "$old_stack" >/dev/null 2>&1 || warn "Could not write the migration to the audit trail"
  # 5. remove the old service and code
  create_systemd_service
  rm -f "$SYSTEMD_DIR/gt-log.service" "$SYSTEMD_DIR/gt-obs.service" "$BIN_DIR/gt-log" "$BIN_DIR/gt-obs"; systemctl daemon-reload >/dev/null 2>&1 || true
  docker image rm gt-log-server:local gt-obs-server:local >/dev/null 2>&1 || true
  mv "$old" "$old.migrated-$ts"
  ok "Old service removed; old code kept without secrets in $old.migrated-$ts (delete it when you are happy: sudo rm -rf $old.migrated-$ts)"
  lock_code_files
  ensure_admin
  validate_install || warn "Some checks failed. Details above; run again any time with: sudo ./install-gt-edge-endpoint-manager.sh --validate"
  echo ""; ok "Migrated to $PRODUCT_NAME. Same address: ${PUBLIC_URL:-}. Admin command: sudo gt-edge-em <command>"
}

# ---------- an installation that already exists (0.6.6): new install, upgrade, nuclear wipe, validate ----------
# Nothing on a host that already has an installation is overwritten or removed unless one of these four is chosen, by the
# menu or by its flag. Unattended runs with no flag stop and say which flags exist.
is_interactive() { [[ -t 0 || "${OBS_INTERACTIVE:-}" == yes ]] && ! $UNATTENDED; }
host_label() { echo "${OBS_HOST_LABEL:-$(hostname -s 2>/dev/null || hostname)}"; }
docker_ok() { command -v docker >/dev/null 2>&1; }
dir_version() { sed -n 's/^  "version": *"\([^"]*\)".*/\1/p' "$1/package.json" 2>/dev/null | head -1; }
env_of() { sed -n "s/^$2=//p" "$1/.env" 2>/dev/null | tail -1; }   # env_of <dir> <KEY>
stack_of() { local p; p=$(env_of "$1" COMPOSE_PROJECT_NAME); echo "${p:-gt-edge-em}"; }
running_count() { docker_ok && (cd "$1" && docker compose -p "$2" ps --status running -q 2>/dev/null | wc -l | tr -d ' ') || echo 0; }

# names that belong to one installation: the default one keeps the usual names, a side-by-side one gets its own
names_for_stack() {
  STACK_NAME="$1"
  if [[ "$STACK_NAME" == gt-edge-em ]]; then SERVICE_NAME=gt-edge-endpoint-manager; LAUNCHD_LABEL=ai.gtedge.endpoint-manager; HOST_CMD="$BIN_DIR/gt-edge-em"; MAC_LOG_DIR=/Library/Logs/gt-edge-em
  else local sfx="${STACK_NAME#gt-edge-em-}"; SERVICE_NAME="gt-edge-endpoint-manager-$sfx"; LAUNCHD_LABEL="ai.gtedge.endpoint-manager.$sfx"; HOST_CMD="$BIN_DIR/gt-edge-em-$sfx"; MAC_LOG_DIR="/Library/Logs/gt-edge-em-$sfx"; fi
}

# Finds what is already on this host. Sets EXISTING_DIRS (GT Edge Endpoint Manager folders), EXIST_LEGACY (GT Log Server,
# see LEGACY_DIR) and EXIST_LEFT (pieces without a folder: a service, a data folder, a database volume). Returns 0 when anything is there.
detect_existing() {
  EXISTING_DIRS=(); EXIST_LEGACY=false; EXIST_LEFT=()
  local d seen=" "
  for d in "$INSTALL_DIR" "$OPT_ROOT/gt-edge-em" "$OPT_ROOT"/gt-edge-em-*; do
    [[ -f "$d/.env" && -f "$d/docker-compose.yml" ]] || continue
    [[ "$seen" == *" $d "* ]] && continue; seen="$seen$d "; EXISTING_DIRS+=("$d")
  done
  [[ -n "$LEGACY_DIR" ]] && EXIST_LEGACY=true
  if [[ ${#EXISTING_DIRS[@]} -eq 0 ]]; then
    [[ -f "$SYSTEMD_DIR/$SERVICE_NAME.service" ]] && EXIST_LEFT+=("service $SERVICE_NAME")
    [[ -e "$LIB_ROOT/$STACK_NAME" ]] && EXIST_LEFT+=("data folder $LIB_ROOT/$STACK_NAME")
    [[ -e "$ETC_ROOT/$STACK_NAME" ]] && EXIST_LEFT+=("key folder $ETC_ROOT/$STACK_NAME")
    if docker_ok && docker volume inspect "${STACK_NAME}_pgdata" >/dev/null 2>&1; then EXIST_LEFT+=("database volume ${STACK_NAME}_pgdata"); fi
    [[ -d "$INSTALL_DIR" && -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]] && EXIST_LEFT+=("folder $INSTALL_DIR (not an installation, but not empty)")
  fi
  [[ ${#EXISTING_DIRS[@]} -gt 0 ]] || $EXIST_LEGACY || [[ ${#EXIST_LEFT[@]} -gt 0 ]]
}
describe_existing() {
  info "An installation already exists on this host:"
  local d n
  for d in "${EXISTING_DIRS[@]+"${EXISTING_DIRS[@]}"}"; do
    n=$(running_count "$d" "$(stack_of "$d")")
    echo "    $PRODUCT_NAME $(dir_version "$d") in $d (project $(stack_of "$d"), $([[ "$n" -gt 0 ]] && echo "running" || echo "not running"), database: $(env_of "$d" OBS_PGDATA)$([[ -n "$(env_of "$d" OBS_PGDATA)" ]] || echo "Docker volume"))"
  done
  if $EXIST_LEGACY; then n=$(running_count "$LEGACY_DIR" "$(legacy_env COMPOSE_PROJECT_NAME)"); echo "    GT Log Server $(dir_version "$LEGACY_DIR") in $LEGACY_DIR (project $(legacy_env COMPOSE_PROJECT_NAME), $([[ "$n" -gt 0 ]] && echo running || echo "not running"))"; fi
  local x; for x in "${EXIST_LEFT[@]+"${EXIST_LEFT[@]}"}"; do echo "    left over: $x"; done
  return 0
}
print_existing_flags() {
  echo "  Nothing was changed. Choose what to do:"
  echo "    sudo ./install-gt-edge-endpoint-manager.sh --new-install [--dir <folder>] [--port <port>]   a second installation next to it"
  echo "    sudo ./install-gt-edge-endpoint-manager.sh --upgrade                                      keep the data, use this release"
  echo "    sudo ./install-gt-edge-endpoint-manager.sh --wipe --confirm \"NUCLEAR WIPE $(host_label)\"     backup, remove everything, install clean"
  echo "    sudo ./install-gt-edge-endpoint-manager.sh --validate-and-reset-admin [email]             check it and get a new super admin password"
}

# Which installation an action works on (--dir, or the only one, or ask).
pick_existing() {
  local d
  if [[ ${#EXISTING_DIRS[@]} -eq 0 && -f "$INSTALL_DIR/.env" && -f "$INSTALL_DIR/docker-compose.yml" ]]; then names_for_stack "$(stack_of "$INSTALL_DIR")"; return 0; fi
  if $DIR_GIVEN; then
    for d in "${EXISTING_DIRS[@]+"${EXISTING_DIRS[@]}"}"; do [[ "$d" == "${INSTALL_DIR%/}" ]] && { names_for_stack "$(stack_of "$d")"; return 0; }; done
    die "No installation in $INSTALL_DIR."
  fi
  [[ ${#EXISTING_DIRS[@]} -gt 0 ]] || return 1
  if [[ ${#EXISTING_DIRS[@]} -gt 1 ]]; then
    if ! is_interactive; then die "More than one installation exists (${EXISTING_DIRS[*]}). Say which with --dir <folder>."; fi
    local i=1; for d in "${EXISTING_DIRS[@]}"; do echo "  $i) $d"; i=$((i+1)); done
    ask "Which installation" "1"; [[ "$REPLY" =~ ^[0-9]+$ && "$REPLY" -ge 1 && "$REPLY" -le ${#EXISTING_DIRS[@]} ]] || die "Not a choice: $REPLY"
    INSTALL_DIR="${EXISTING_DIRS[$((REPLY-1))]}"
  else INSTALL_DIR="${EXISTING_DIRS[0]}"; fi
  names_for_stack "$(stack_of "$INSTALL_DIR")"
}

existing_menu() {   # 0.6.7.1: the same six choices as the endpoint-manager command
  echo ""; echo "What would you like to do?"
  echo "  1) New install"
  echo "  2) Upgrade"
  echo "  3) Full installation wipe (not recoverable)"
  echo "  4) Validate the installation and generate a new super admin password"
  echo "  5) Add a user"
  echo "  6) Quit"
  echo "  (New install goes side by side: its own folder, name and port. Upgrade keeps all data and settings. The wipe takes a"
  echo "   last safety dump, then removes everything. Desktop config, Google sign-in and the Postgres connector: see --help.)"
  ask "Choose" ""
  case "$REPLY" in
    1) ACTION=new-install ;; 2) ACTION=upgrade ;; 3) ACTION=wipe ;; 4) ACTION=validate-admin ;; 5) ACTION=add-user ;;
    6|q|Q) exit 0 ;; *) die "Nothing chosen. Nothing was changed." ;;
  esac
}

# ----- 1. New install, side by side -----
port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
side_by_side_setup() {
  local d="${INSTALL_DIR%/}" n base used="" x pt
  if ! $DIR_GIVEN; then
    n=2; base="$OPT_ROOT/gt-edge-em"; d="$base-$n"; while [[ -e "$d" ]]; do n=$((n+1)); d="$base-$n"; done
    if is_interactive; then ask "Folder for the new installation" "$d"; d="${REPLY%/}"; fi
  fi
  [[ "$d" == /* ]] || die "Use a full folder path: $d"
  [[ ! -f "$d/.env" ]] || die "$d already holds an installation. The installer never overwrites one: use --upgrade, --wipe, or another --dir."
  [[ -z "$(ls -A "$d" 2>/dev/null)" ]] || die "$d is not empty. Choose an empty or new folder (--dir)."
  INSTALL_DIR="$d"
  local sfx; sfx=$(basename "$d" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-' | sed 's/^-*//; s/-*$//'); sfx="${sfx#gt-edge-em-}"; [[ -n "$sfx" && "$sfx" != gt-edge-em ]] || sfx=alt
  names_for_stack "gt-edge-em-$sfx"
  for x in "${EXISTING_DIRS[@]+"${EXISTING_DIRS[@]}"}"; do
    [[ "$(stack_of "$x")" != "$STACK_NAME" ]] || die "The compose project name $STACK_NAME is already used by $x. Choose another folder name."
    pt=$(env_of "$x" OBS_PUBLISHED_PORT); used="$used ${pt:-8088}"
  done
  if $EXIST_LEGACY; then pt=$(legacy_env OBS_PUBLISHED_PORT); used="$used ${pt:-8088}"; fi
  if [[ -z "$SIDE_PORT" ]]; then
    SIDE_PORT=8089; while port_in_use "$SIDE_PORT" || [[ " $used " == *" $SIDE_PORT "* ]]; do SIDE_PORT=$((SIDE_PORT+1)); done
    if is_interactive; then ask "Port for the new installation" "$SIDE_PORT"; SIDE_PORT="$REPLY"; fi
  fi
  [[ "$SIDE_PORT" =~ ^[0-9]+$ && "$SIDE_PORT" -ge 1024 && "$SIDE_PORT" -le 65535 ]] || die "Port must be a number from 1024 to 65535: $SIDE_PORT"
  [[ " $used " != *" $SIDE_PORT "* ]] || die "Port $SIDE_PORT belongs to the installation that is already here. Choose another with --port."
  ! port_in_use "$SIDE_PORT" || die "Port $SIDE_PORT is already in use on this host. Choose another with --port."
  KEEP_PG_VOLUME="${STACK_NAME}_pgdata"; KEEP_DREMIO_VOLUME="${STACK_NAME}_dremio"
  echo ""; info "New installation next to the existing one (the existing one is not touched):"
  echo "    folder $INSTALL_DIR, compose project $STACK_NAME, port $SIDE_PORT, service $SERVICE_NAME, command $(basename "$HOST_CMD")"
}

# ----- shared: safety dump and admin -----
# dump_db <folder> <stack> <file>: pg_dump of the database through its own container (record contents stay encrypted)
dump_db() {
  local dir="$1" stack="$2" file="$3"
  docker_ok || return 1
  if [[ -z "$(cd "$dir" && docker compose -p "$stack" ps --status running -q db 2>/dev/null)" ]]; then
    (cd "$dir" && docker compose -p "$stack" up -d db >/dev/null 2>&1) || true
    local i; for i in 1 2 3 4 5 6 7 8 9 10; do (cd "$dir" && docker compose -p "$stack" exec -T db pg_isready -q >/dev/null 2>&1) && break; sleep 3; done
  fi
  if (cd "$dir" && docker compose -p "$stack" exec -T db pg_dump -U obs -d obs) | gzip > "$file" && [[ -s "$file" ]]; then chmod 600 "$file"; return 0; fi
  rm -f "$file"; return 1
}

# A super admin is always there after an upgrade or a migration (0.6.6): a GT Log Server before 0.6.2 never had one, and
# the console is only reachable with the setup token without it. When there is no active super admin with a password, one
# is created and its password is shown once (interactive: it asks for the email, default admin@gt-edge-em.local;
# unattended: OBS_ADMIN_EMAIL or the default, password in a root-only file). An existing admin is never changed here.
ensure_admin() {
  local out; out=$(dc exec -T app node src/cli.js list-users 2>/dev/null || true)
  if grep -Eq $'\tadmin\tactive\tpassword\t' <<<"$out"; then ok "A super admin with a password exists"; return 0; fi
  warn "No active super admin with a password was found, so one is created now."
  ADMIN_SHOWN=false; setup_admin
  if [[ "${ADMIN_SHOWN:-false}" == true ]]; then info "Sign in at $PUBLIC_URL as ${ADMIN_EMAIL:-the super admin} with the password shown above (you choose a new one at first sign-in)."; fi
}

# ----- 2. Upgrade -----
merge_env_defaults() {   # settings added by a newer release: copy their defaults into .env, never change a value that is there
  local env="$INSTALL_DIR/.env" ex="$INSTALL_DIR/.env.example" line key n=0
  [[ -f "$ex" ]] || return 0
  while IFS= read -r line; do
    [[ "$line" =~ ^([A-Z][A-Z0-9_]*)= ]] || continue; key="${BASH_REMATCH[1]}"
    grep -q "^$key=" "$env" || { [[ $n -eq 0 ]] && printf '\n# new settings added by the %s upgrade\n' "$INSTALLER_VERSION" >> "$env"; echo "$line" >> "$env"; n=$((n+1)); }
  done < "$ex"
  [[ $n -eq 0 ]] || info "$n new setting(s) added to .env with their default values"
}
upgrade_em() {
  local here old_v new_v ts bk code
  here="$SCRIPT_DIR"
  [[ "$here" != "${INSTALL_DIR%/}" ]] || die "Run the upgrade from a fresh copy of the repository, not from the installed folder: git clone $SOURCE_REPO && cd GT-Edge-Endpoint-Manager && sudo ./install-gt-edge-endpoint-manager.sh --upgrade"
  [[ -f "$here/package.json" && -f "$here/docker-compose.yml" ]] || die "This installer is not next to the server files. Clone the repository and run it from there: git clone $SOURCE_REPO"
  load_install
  old_v=$(dir_version "$INSTALL_DIR"); new_v=$(dir_version "$here"); [[ -n "$new_v" ]] || new_v="$INSTALLER_VERSION"
  echo ""; info "Upgrade: $PRODUCT_NAME ${old_v:-unknown} to $new_v in $INSTALL_DIR"
  echo "  1. a database dump and a copy of the current code are saved to $MIGRATION_BACKUP_DIR (root only)"
  echo "  2. the new code replaces the old; settings (.env), secrets, certificates, Desktop configs and the database are kept"
  echo "  3. the service restarts; if it does not come up healthy the previous code is put back"
  echo "  4. validation runs, and a super admin is created if there is none"
  [[ "$old_v" != "$new_v" ]] || warn "The installed version is already $new_v; the files are put in place again."
  if ! $UNATTENDED; then yesno "Upgrade now?" "y" || die "Not upgraded. Nothing was changed."; fi
  ts=$(date +%Y%m%d-%H%M%S); mkdir -p "$MIGRATION_BACKUP_DIR"; chmod 700 "$MIGRATION_BACKUP_DIR"
  bk="$MIGRATION_BACKUP_DIR/pre-upgrade-$ts.sql.gz"; code="$MIGRATION_BACKUP_DIR/pre-upgrade-code-$ts.tar.gz"
  if dump_db "$INSTALL_DIR" "$STACK_NAME" "$bk"; then ok "Database dump saved: $bk ($(du -h "$bk" | cut -f1); record contents in it stay encrypted)"
  else $UNATTENDED && die "The database dump failed, so nothing was changed. Is the server running? (docker compose ps in $INSTALL_DIR)"; yesno "The database dump failed. Continue without it?" "n" || die "Stopped before changing anything"; fi
  local p keep=(); for p in "${CODE_PATHS[@]}"; do [[ -e "$INSTALL_DIR/$p" ]] && keep+=("$p"); done
  tar -C "$INSTALL_DIR" -czf "$code" "${keep[@]}" && chmod 600 "$code" && ok "Current code saved: $code"
  unlock_code_files
  for p in src public migrations scripts client deploy release; do rm -rf "${INSTALL_DIR:?}/$p"; done   # no stale file may remain: the signed list covers every file
  place_files
  merge_env_defaults
  info "Building and starting $PRODUCT_NAME $new_v"
  if ! { dc build -q && dc up -d && WAIT_NO_DIE=true wait_healthy "${PROFILE[@]}"; }; then
    err "The upgraded service did not come up healthy. Putting the previous code back."
    unlock_code_files; for p in src public migrations scripts client deploy release; do rm -rf "${INSTALL_DIR:?}/$p"; done
    tar -C "$INSTALL_DIR" -xzf "$code"; dc build -q >/dev/null 2>&1 || true; dc up -d >/dev/null 2>&1 || true; lock_code_files
    die "Upgrade rolled back to ${old_v:-the previous code}. Your data was not changed. The dump ($bk) and the old code ($code) are kept. Send the output above to GT Edge support."
  fi
  create_systemd_service
  lock_code_files
  ok "Upgraded to $new_v"
  ensure_admin
  validate_install || warn "Some checks failed. Details above; run again any time with: sudo ./install-gt-edge-endpoint-manager.sh --validate"
  echo ""; ok "Upgrade finished: $PRODUCT_NAME $new_v at ${PUBLIC_URL:-$INSTALL_DIR}. Safety copies: $bk and $code"
}
upgrade_existing() {
  docker_ok || die "Docker is not installed. Nothing to upgrade."
  if [[ ${#EXISTING_DIRS[@]} -gt 0 ]]; then
    pick_existing; check_root; check_os; check_resources; check_cpu; check_machine_id
    upgrade_em
    if $EXIST_LEGACY; then warn "GT Log Server in $LEGACY_DIR is still there and was not touched. Remove it (and its data) on purpose with: sudo ./install-gt-edge-endpoint-manager.sh --wipe"; fi
  elif $EXIST_LEGACY; then
    $UNATTENDED && MIGRATE=true
    migrate_legacy
  elif $MIGRATE; then die "No GT Log Server installation found to migrate (looked in /opt/gt-log and /opt/gt-obs; use --from <dir>)"
  else die "There is no installation to upgrade on this host. Run without options for a new install."; fi
}

# ----- 3. Nuclear wipe -----
safe_path() { [[ "$1" =~ ^/[^/]+/[^/]+ && "$1" != "${HOME:-/root}" && "$1" != /home/* && "$1" != /usr/* && "$1" != /var && "$1" != /var/lib && "$1" != /etc ]]; }
# backup_install <folder> <stack> <label> <backup dir>: database dump and configuration (settings, secrets, certificates, Desktop configs)
backup_install() {
  local dir="$1" stack="$2" label="$3" dest="$4" n=0 items=() x
  if dump_db "$dir" "$stack" "$dest/$label-database.sql.gz"; then ok "Database dump: $dest/$label-database.sql.gz ($(du -h "$dest/$label-database.sql.gz" | cut -f1))"; n=$((n+1))
  else warn "Could not dump the database of $label"; WIPE_BACKUP_FAILED=true; fi
  for x in .env secrets certs desktop-configs; do [[ -e "$dir/$x" ]] && items+=("$x"); done
  if [[ ${#items[@]} -gt 0 ]] && tar -C "$dir" -czf "$dest/$label-config.tar.gz" "${items[@]}" && chmod 600 "$dest/$label-config.tar.gz"; then ok "Configuration: $dest/$label-config.tar.gz (settings, secrets, certificates; root only)"; n=$((n+1))
  else warn "Could not save the configuration of $label"; WIPE_BACKUP_FAILED=true; fi
}
# remove_install <folder> <stack> <unit> <host command...>: stops it and removes its containers, volumes, encrypted volume, service and folder
remove_install() {
  local dir="$1" stack="$2" unit="$3"; shift 3
  local prof=(--profile cloudflare --profile dremio) pgdata mnt vol x lib
  pgdata=$(env_of "$dir" OBS_PGDATA)
  systemctl disable --now "$unit.service" >/dev/null 2>&1 || true; rm -f "$SYSTEMD_DIR/$unit.service"
  if [[ "$OS" == Darwin ]]; then launchctl bootout system "$LAUNCHD_DIR/$LAUNCHD_LABEL.plist" >/dev/null 2>&1 || true; rm -f "$LAUNCHD_DIR/$LAUNCHD_LABEL.plist"; fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  (cd "$dir" && docker compose -p "$stack" "${prof[@]}" down -v --remove-orphans >/dev/null 2>&1) || true
  for vol in "${stack}_pgdata" "${stack}_dremio" "$(env_of "$dir" OBS_PG_VOLUME)" "$(env_of "$dir" OBS_DREMIO_VOLUME)"; do [[ -n "$vol" ]] && docker volume rm -f "$vol" >/dev/null 2>&1 || true; done
  docker image rm -f gt-edge-endpoint-manager:local gt-log-server:local gt-obs-server:local >/dev/null 2>&1 || true
  if [[ -n "$pgdata" ]]; then   # encrypted database volume: unmount, close, forget, and remove its image and key
    mnt=$(dirname "$pgdata"); lib=$(basename "$(dirname "$mnt")")
    if [[ "$mnt" == "$LIB_ROOT"/gt-*/pgdata && "$lib" =~ ^gt-(edge-em|log|obs)(-[a-z0-9-]+)?$ ]]; then
      umount "$mnt" >/dev/null 2>&1 || true; cryptsetup close "$lib-pgdata" >/dev/null 2>&1 || true
      [[ -f "$ETC_ROOT/crypttab" ]] && sed -i "/^$lib-pgdata /d" "$ETC_ROOT/crypttab"
      [[ -f "$ETC_ROOT/fstab" ]] && sed -i "\\#^/dev/mapper/$lib-pgdata #d" "$ETC_ROOT/fstab"
      rm -rf "${LIB_ROOT:?}/$lib" "${ETC_ROOT:?}/$lib"; ok "Encrypted database volume removed ($mnt)"
    else warn "The database folder $pgdata is not one this installer created; it was left in place."; fi
  fi
  for x in "$@"; do rm -f "$x"; done
  if safe_path "$dir"; then
    [[ "$OS" == Linux ]] && command -v chattr >/dev/null 2>&1 && chattr -R -i "$dir" 2>/dev/null || true
    rm -rf "$dir"; ok "Removed $dir (containers, volumes and service too)"
  else warn "Not removing $dir (it does not look like an installation folder)"; fi
}
wipe_existing() {
  check_root; docker_ok || die "Docker is not installed. Nothing to wipe."
  local d phrase typed ts dest n_targets=0 first_dir="" first_stack="" first_port=""
  [[ ${#EXISTING_DIRS[@]} -gt 0 ]] || $EXIST_LEGACY || [[ ${#EXIST_LEFT[@]} -gt 0 ]] || die "There is nothing to wipe on this host."
  # which installations: --dir narrows it to that one; otherwise every one found
  local targets=(); if $DIR_GIVEN && [[ ${#EXISTING_DIRS[@]} -gt 0 ]]; then for d in "${EXISTING_DIRS[@]}"; do [[ "$d" == "${INSTALL_DIR%/}" ]] && targets+=("$d"); done; else targets=("${EXISTING_DIRS[@]+"${EXISTING_DIRS[@]}"}"); fi
  echo ""; err "NUCLEAR WIPE: this permanently removes, on this host:"
  for d in "${targets[@]+"${targets[@]}"}"; do echo "    $PRODUCT_NAME in $d: its containers, database (all users, records, audit trail), keys, settings, certificates, Desktop configs, service and encrypted volume"; n_targets=$((n_targets+1)); done
  local legacy_in=$EXIST_LEGACY; if $DIR_GIVEN && [[ ${#targets[@]} -gt 0 ]]; then legacy_in=false; fi
  if $legacy_in; then echo "    GT Log Server in $LEGACY_DIR: its containers, database, secrets, service and encrypted volume"; n_targets=$((n_targets+1)); fi
  local x; for x in "${EXIST_LEFT[@]+"${EXIST_LEFT[@]}"}"; do echo "    left over: $x"; done
  echo "  Paired GT Edge Desktop apps will stop reporting until they are enrolled again on the new server."
  # a backup first, always: database dump plus configuration
  ts=$(date +%Y%m%d-%H%M%S); dest="$MIGRATION_BACKUP_DIR/wipe-$ts"; mkdir -p "$dest"; chmod 700 "$MIGRATION_BACKUP_DIR" "$dest"
  WIPE_BACKUP_FAILED=false
  echo ""; info "Backup first (kept after the wipe):"
  for d in "${targets[@]+"${targets[@]}"}"; do backup_install "$d" "$(stack_of "$d")" "$(basename "$d")" "$dest"; done
  if $legacy_in; then backup_install "$LEGACY_DIR" "$(legacy_env COMPOSE_PROJECT_NAME)" "$(basename "$LEGACY_DIR")" "$dest"; fi
  echo ""; echo -e "${GREEN}  BACKUP FOLDER: $dest${NC}   (root only; the database dump and the configuration together restore everything, see docs/BACKUP.md)"
  if $WIPE_BACKUP_FAILED; then
    if $UNATTENDED && [[ ! "${OBS_WIPE_SKIP_BACKUP:-}" =~ ^(yes|true|1)$ ]]; then die "The backup is incomplete, so nothing was removed. (Set OBS_WIPE_SKIP_BACKUP=yes only if you accept losing the data.)"; fi
    $UNATTENDED || yesno "The backup is incomplete (see above). Wipe anyway and lose that data?" "n" || die "Stopped. Nothing was removed."
  fi
  # a strong confirmation, typed
  phrase="NUCLEAR WIPE $(host_label)"
  if [[ -n "$CONFIRM_PHRASE" ]]; then typed="$CONFIRM_PHRASE"
  elif is_interactive; then echo ""; echo "  To remove everything listed above, type exactly:  $phrase"; read -r -p "  > " typed
  else die "Not wiped. Nothing was removed. Add:  --confirm \"$phrase\"  (the backup above was already taken)"; fi
  [[ "$typed" == "$phrase" ]] || die "That is not the confirmation phrase. Nothing was removed (the backup is in $dest)."
  # remove
  echo ""; info "Removing"
  for d in "${targets[@]+"${targets[@]}"}"; do
    local st; st=$(stack_of "$d"); names_for_stack "$st"
    [[ -n "$first_dir" ]] || { first_dir="$d"; first_stack="$st"; first_port=$(env_of "$d" OBS_PUBLISHED_PORT); }
    remove_install "$d" "$st" "$SERVICE_NAME" "$HOST_CMD"
  done
  if [[ ${#targets[@]} -eq 0 && ${#EXIST_LEFT[@]} -gt 0 ]]; then remove_leftovers; fi
  if $legacy_in; then
    local lst; lst=$(legacy_env COMPOSE_PROJECT_NAME); lst="${lst:-gt-obs}"
    remove_install "$LEGACY_DIR" "$lst" gt-log "$BIN_DIR/gt-log" "$BIN_DIR/gt-obs"; rm -f "$SYSTEMD_DIR/gt-obs.service"
  fi
  names_for_stack gt-edge-em
  ok "Wiped. The backup stays in $dest"
  EXISTING_DIRS=(); EXIST_LEGACY=false; LEGACY_DIR=""; EXIST_LEFT=(); SIDE_PORT=""; KEEP_PG_VOLUME=""; KEEP_DREMIO_VOLUME=""
  if [[ -n "$first_dir" ]]; then   # a clean install goes where the wiped one was, with its names and port
    INSTALL_DIR="$first_dir"; names_for_stack "$first_stack"
    if [[ "$first_stack" != gt-edge-em ]]; then SIDE_PORT="$first_port"; KEEP_PG_VOLUME="${first_stack}_pgdata"; KEEP_DREMIO_VOLUME="${first_stack}_dremio"; fi
  fi
}
# pieces of an installation whose folder is already gone (a service, a data folder, a database volume)
remove_leftovers() {
  local x="$STACK_NAME"
  systemctl disable --now "$SERVICE_NAME.service" >/dev/null 2>&1 || true; rm -f "$SYSTEMD_DIR/$SERVICE_NAME.service"; systemctl daemon-reload >/dev/null 2>&1 || true
  docker volume rm -f "${x}_pgdata" "${x}_dremio" >/dev/null 2>&1 || true
  if [[ -d "$LIB_ROOT/$x/pgdata" ]]; then umount "$LIB_ROOT/$x/pgdata" >/dev/null 2>&1 || true; cryptsetup close "$x-pgdata" >/dev/null 2>&1 || true
    [[ -f "$ETC_ROOT/crypttab" ]] && sed -i "/^$x-pgdata /d" "$ETC_ROOT/crypttab"; [[ -f "$ETC_ROOT/fstab" ]] && sed -i "\\#^/dev/mapper/$x-pgdata #d" "$ETC_ROOT/fstab"; fi
  rm -rf "${LIB_ROOT:?}/$x" "${ETC_ROOT:?}/$x"; rm -f "$HOST_CMD"
  ok "Left-over pieces removed (service, data folder, database volume)"
}

# ----- 4. Validate and generate a new super admin password -----
validate_and_reset_admin() {
  pick_existing || die "No installation found. Run without options for a new install."
  load_install
  info "Step 1 of 2: validating the installation"
  validate_install || true
  local f1=$VAL_FAIL
  echo ""; info "Step 2 of 2: super admin (created if there is none, otherwise its password is reset)"
  ACTION=reset-admin; ADMIN_SHOWN=false
  setup_admin "${ACTION_ARGS[0]:-}"
  echo ""; validate_install >/dev/null 2>&1 || true
  if [[ $VAL_FAIL -eq 0 ]]; then ok "Validation now: all checks passed ($VAL_PASS passed, $VAL_WARN note(s)); before the change $f1 failed"; else warn "Validation now: $VAL_FAIL check(s) still fail (run --validate for details); before the change $f1 failed"; fi
}

run_action() {
  resolve_names; mac_env; check_root
  docker_ok || die "Docker is not installed. Run: sudo ./install-gt-edge-endpoint-manager.sh"
  # an action works on the installation that exists (the one in --dir, or the only one, or it asks)
  detect_existing || true
  if [[ ${#EXISTING_DIRS[@]} -gt 0 ]]; then pick_existing
  elif $EXIST_LEGACY; then die "This host still has GT Log Server in $LEGACY_DIR and no $PRODUCT_NAME yet. Upgrade first: sudo ./install-gt-edge-endpoint-manager.sh --upgrade"; fi
  load_install
  case "$ACTION" in
    validate) validate_install ;;
    validate-admin) validate_and_reset_admin ;;
    reset-admin) setup_admin "${ACTION_ARGS[0]:-}" ;;
    add-user) add_user_cli ;;
    desktop-config) desktop_config_cli ;;
    configure-sso) configure_sso ;;
    pg-connector) pg_connector_cli ;;
  esac
}

# 0.6.7 (Tom, Dec 8 12:49 AM): Postgres connector. Publishes the database port for reporting tools: TLS 1.3 only (as for the
# app), SCRAM-SHA-256 passwords, and connector roles (members of gtem_reporting) only from the allowed source networks. The
# server's own database user is accepted only from the container network (samenet). Off until run; "off" removes it again.
# Read-only roles are created in the console (Settings, Postgres connector), which also has to be turned on there.
pg_env_set() { local k="$1" v="$2" env="$INSTALL_DIR/.env"; sed -i.tmp "/^$k=/d" "$env" && rm -f "$env.tmp"; [[ -n "$v" ]] && echo "$k=$v" >> "$env"; return 0; }
pg_compose_files() {   # current COMPOSE_FILE without the connector file, then optionally with it
  local cur; cur=$(sed -n 's/^COMPOSE_FILE=//p' "$INSTALL_DIR/.env" | tail -1); cur="${cur:-docker-compose.yml}"
  cur=$(tr ':' '\n' <<<"$cur" | grep -vx 'docker-compose.pgconnector.yml' | paste -sd: -)
  [[ "${1:-}" == add ]] && cur="$cur:docker-compose.pgconnector.yml"; echo "$cur"
}
pg_connector_cli() {
  local dir="$INSTALL_DIR/pgconnector" port host allow c hba lines="" d="$INSTALL_DIR/certs/db" san
  if [[ "${ACTION_ARGS[0]:-}" == off ]]; then
    pg_env_set COMPOSE_FILE "$(pg_compose_files)"; pg_env_set OBS_PG_CONNECTOR_PORT ""; pg_env_set OBS_PG_CONNECTOR_HOST ""; pg_env_set OBS_PG_CONNECTOR_ALLOW ""
    rm -f "$INSTALL_DIR/docker-compose.pgconnector.yml"; rm -rf "$dir"
    dc up -d db app >/dev/null 2>&1 || die "Could not restart the services; see: docker compose logs db app"
    ok "Postgres connector closed: the database port is no longer published"; return 0
  fi
  echo ""; info "Postgres connector for reporting tools (Power BI, Tableau, Metabase, Grafana, Excel)"
  echo "  Reporting tools connect straight to PostgreSQL with TLS 1.3 and a read-only role you create in the console."
  [[ "$MODE" == cloudflare ]] && echo "  Note: the Cloudflare tunnel carries the web console only. Reporting tools reach the database at this server's own IP or LAN name."
  port="${OBS_PG_CONNECTOR_PORT:-}"; if [[ -z "$port" ]]; then if is_interactive; then ask "Port for reporting tools" "5432"; port="$REPLY"; else port=5432; fi; fi
  [[ "$port" =~ ^[0-9]+$ && $port -ge 1024 && $port -le 65535 ]] || die "The port must be a number from 1024 to 65535"
  [[ "$port" == "$PORT" ]] && die "Port $port is the web console's port; choose another"
  host="${OBS_PG_CONNECTOR_HOST:-}"; if [[ -z "$host" ]]; then local guess; guess=$( { hostname -I 2>/dev/null || ipconfig getifaddr en0 2>/dev/null; } | awk '{print $1}'); if is_interactive; then ask "Address reporting tools use for this server (IP or DNS name)" "$guess"; host="$REPLY"; else host="$guess"; fi; fi
  [[ "$host" =~ ^[A-Za-z0-9.:-]{1,253}$ ]] || die "Not an IP address or DNS name: $host"
  allow="${OBS_PG_CONNECTOR_ALLOW-unset}"; if [[ "$allow" == unset ]]; then allow=""; if is_interactive; then ask "Allowed source IPs or networks, comma separated (for example 10.0.0.0/8,203.0.113.7/32; empty = any)" ""; allow="$REPLY"; fi; fi
  allow=$(tr -d ' ' <<<"$allow")
  for c in ${allow//,/ }; do [[ "$c" =~ ^[0-9.]+/[0-9]{1,2}$ || "$c" =~ ^[0-9A-Fa-f:]+/[0-9]{1,3}$ ]] || die "Not a network in CIDR form: $c (for one address use /32)"; lines+="hostssl obs +gtem_reporting $c scram-sha-256"$'\n'; done
  [[ -n "$lines" ]] || lines="hostssl obs +gtem_reporting 0.0.0.0/0 scram-sha-256"$'\n'"hostssl obs +gtem_reporting ::/0 scram-sha-256"$'\n'
  mkdir -p "$dir"; chmod 755 "$dir"; hba="$dir/pg_hba.conf"
  { echo "# GT Edge Endpoint Manager: PostgreSQL client authentication with the Postgres connector (written by the installer $INSTALLER_VERSION)."
    echo "local   all   all                 trust"
    echo "host    all   all   127.0.0.1/32  scram-sha-256"
    echo "# the server itself, on the container network only"
    echo "hostssl obs   obs   samenet       scram-sha-256"
    echo "# read-only connector roles (members of gtem_reporting), TLS only, from the allowed networks"
    printf '%s' "$lines"
    echo "# everything else is refused"
    echo "host    all   all   0.0.0.0/0     reject"
    echo "host    all   all   ::/0          reject"; } > "$hba"; chmod 644 "$hba"
  # the database certificate must name the address reporting tools use, so sslmode=verify-full works; same CA as before
  if [[ -s "$INSTALL_DIR/secrets/db-ca.key" ]] && ! openssl x509 -in "$d/server.crt" -noout -ext subjectAltName 2>/dev/null | grep -q "$host"; then
    if [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then san="DNS:db,IP:$host"; else san="DNS:db,DNS:$host"; fi
    openssl req -new -key "$d/server.key" -subj "/CN=db" -out "$d/server.csr" 2>/dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san" > "$d/ext.cnf"
    openssl x509 -req -in "$d/server.csr" -CA "$d/ca.crt" -CAkey "$INSTALL_DIR/secrets/db-ca.key" -CAcreateserial -days 3650 -extfile "$d/ext.cnf" -out "$d/server.crt" 2>/dev/null || die "Could not renew the database certificate"
    rm -f "$d/server.csr" "$d/ext.cnf" "$d/ca.srl"; chmod 644 "$d/server.crt"; ok "Database certificate now also names $host"
  fi
  cat > "$INSTALL_DIR/docker-compose.pgconnector.yml" <<YML
# 0.6.7 Postgres connector, added by install-gt-edge-endpoint-manager.sh --postgres-connector (remove with: --postgres-connector off)
services:
  db:
    ports:
      - "\${OBS_PG_CONNECTOR_PORT:-5432}:5432"
    volumes:
      - ./pgconnector/pg_hba.conf:/etc/gt-edge-em/pg_hba.conf:ro
YML
  pg_env_set COMPOSE_FILE "$(pg_compose_files add)"; pg_env_set OBS_PG_CONNECTOR_PORT "$port"; pg_env_set OBS_PG_CONNECTOR_HOST "$host"; pg_env_set OBS_PG_CONNECTOR_ALLOW "$allow"
  dc up -d db app >/dev/null 2>&1 || die "Could not restart the services; see: docker compose logs db app"
  ok "PostgreSQL is reachable for reporting tools at $host:$port (TLS 1.3, SCRAM-SHA-256${allow:+, from $allow only})"
  echo "  Next: in the web console, Settings, Postgres connector: turn it on and create a read-only role. Its connection string is shown once."
  echo "  Reporting tools need the database CA certificate for sslmode=verify-full: $d/ca.crt"
  echo "  Open TCP port $port in this server's firewall for the allowed networks only. To close it again: sudo ./install-gt-edge-endpoint-manager.sh --postgres-connector off"
}

# macOS: Homebrew tools first on PATH, and the Docker user's home, for every action
mac_env() {
  [[ "$OS" == Darwin ]] || return 0
  HOME_U=$(dscl . -read "/Users/${SUDO_USER:-root}" NFSHomeDirectory 2>/dev/null | awk '{print $2}'); HOME_U="${HOME_U:-/Users/${SUDO_USER:-root}}"
  local b; if b=$(brew_bin); then PATH="$(dirname "$b"):$PATH"; export PATH; fi
  [[ -d /opt/homebrew/opt/openssl@3/bin ]] && export PATH="/opt/homebrew/opt/openssl@3/bin:$PATH"
  [[ -d /usr/local/opt/openssl@3/bin ]] && export PATH="/usr/local/opt/openssl@3/bin:$PATH"
  HOST_ID_FILE="$INSTALL_DIR/host/machine-id"; return 0
}

main() {
  parse_args "$@"
  resolve_names
  mac_env
  header
  # --migrate (and --from) are --upgrade for a GT Log Server installation
  if $MIGRATE && [[ -z "$ACTION" ]]; then ACTION=upgrade; fi
  if [[ -z "$ACTION" || "$ACTION" == new-install || "$ACTION" == upgrade || "$ACTION" == wipe ]]; then
    local found=false; detect_existing && found=true
    # 0.6.6: something is already here. Never overwrite it silently: ask (or stop) unless an option says what to do.
    if $found && [[ -z "$ACTION" ]]; then
      describe_existing
      if $UNATTENDED && [[ "${OBS_MIGRATE:-}" =~ ^(yes|true|1)$ && ${#EXISTING_DIRS[@]} -eq 0 ]] && $EXIST_LEGACY; then ACTION=upgrade; MIGRATE=true
      elif is_interactive; then existing_menu
      else echo ""; err "An installation already exists, so this run would overwrite or collide with it."; print_existing_flags; exit 2; fi
    fi
    case "$ACTION" in
      upgrade) detect_existing || true; upgrade_existing; exit 0 ;;
      wipe) detect_existing || true; wipe_existing; $NO_REINSTALL && exit 0; ACTION="" ;;
      new-install) if $found; then side_by_side_setup; fi; ACTION="" ;;   # with nothing here yet it is the normal install
    esac
  fi
  if [[ -n "$ACTION" ]]; then run_action; exit $?; fi
  check_root; check_os; check_resources; check_cpu; check_machine_id
  if [[ -z "$MODE" ]]; then
    echo "How should GT Edge Desktop apps reach this server?"
    echo "  1) Cloudflare hostname, like the GT Edge AI OS server (recommended for apps outside your network)"
    echo "  2) This server's IP address or local DNS name (LAN, VPN)"
    ask "Choose" "1"; [[ "$REPLY" == "2" ]] && MODE=ip || MODE=cloudflare
  fi
  [[ "$MODE" == "cloudflare" || "$MODE" == "ip" ]] || die "--mode must be cloudflare or ip"
  install_deps
  place_files
  check_mac_file_sharing
  setup_encrypted_volume
  gen_secrets
  gen_db_certs
  if [[ "$MODE" == "cloudflare" ]]; then setup_cloudflare; else setup_ip_mode; fi
  setup_backup
  write_env
  start_services
  create_systemd_service
  lock_code_files
  ADMIN_SHOWN=false; setup_admin
  validate_install || warn "Some checks failed. Details above; run again any time with: sudo ./install-gt-edge-endpoint-manager.sh --validate"
  show_result
}
# Run main only when executed (tests source this file to exercise the functions).
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
