#!/usr/bin/env bash
# GT Log Server installer, formerly GT Edge Observability and Audit Server (Ubuntu 22.04+ / Debian 12+, x86_64 or arm64).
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
# Usage: sudo ./install.sh [--dir /opt/gt-log] [--mode cloudflare|ip] [--unattended] [--skip-docker-install]
# Unattended mode reads: CF_API_TOKEN, CF_ACCOUNT_ID, OBS_HOSTNAME (cloudflare) or OBS_IP (ip), OBS_ENCRYPT_VOLUME=yes|no,
#                        OBS_VOLUME_GB, CF_ZONE_WIDE_TLS13=yes|no
#   Backups (optional): OBS_BACKUP_PROVIDER=s3|r2|b2|minio, OBS_BACKUP_BUCKET, OBS_BACKUP_REGION, OBS_BACKUP_ENDPOINT (minio, or to override),
#                       OBS_BACKUP_R2_ACCOUNT_ID (r2), OBS_BACKUP_KEY_ID, OBS_BACKUP_APP_KEY (Backblaze: keyID and applicationKey), OBS_BACKUP_SCHEDULE
#   Streaming (optional, needs the backup storage): OBS_LAKE_ENABLED=yes|no (default yes when storage is set), OBS_LAKE_FLUSH_SECONDS
#   CPU without AVX2 (some virtual machines hide it): --allow-no-avx2 or OBS_ALLOW_NO_AVX2=yes installs anyway, with streaming off
#   After install, any time:  sudo ./install.sh --validate                     check the whole installation, pass or fail per item
#                             sudo ./install.sh --reset-admin [email]          new super admin password (shown once on this terminal)
#                             sudo ./install.sh --add-user <email> <admin|auditor|security> [name]
#                             sudo ./install.sh --desktop-config ["label"] [days]  encrypted, signed config file for GT Edge Desktop
#                             sudo ./install.sh --configure-sso                 Google Workspace (or other OpenID Connect) sign-in
#   Super admin at install:   OBS_ADMIN_EMAIL (default admin@gt-log.local)
set -euo pipefail

INSTALLER_VERSION="0.6.4"
INSTALL_DIR=""          # default /opt/gt-log; an existing installation in /opt/gt-obs (before the rename) is kept in place
STACK_NAME="gt-log"     # host names: compose project, /var/lib/<name>, /etc/<name>, LUKS mapper, tunnel; gt-obs on older installs
MODE=""
UNATTENDED=false
SKIP_DOCKER_INSTALL=false
ACTION=""              # install (default) | validate | reset-admin | add-user
ACTION_ARGS=()
ALLOW_NO_AVX2=false
NO_AVX2=false           # set by check_cpu when the CPU does not report AVX2
MIN_RAM_GB=2
MIN_DISK_GB=10
SOURCE_REPO="${OBS_SOURCE_REPO:-https://github.com/GT-Edge-AI/GT-Edge-Log-Server.git}"
CF_API="${CF_API:-https://api.cloudflare.com/client/v4}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
ok()   { echo -e "${GREEN}✓ $1${NC}"; }
err()  { echo -e "${RED}✗ $1${NC}" >&2; }
warn() { echo -e "${YELLOW}⚠ $1${NC}"; }
info() { echo -e "${BLUE}ℹ $1${NC}"; }
die()  { err "$1"; exit 1; }
header() {
  echo ""; echo -e "${BLUE}================================================================${NC}"
  echo -e "${BLUE}  GT Log Server${NC}"
  echo -e "${BLUE}  Installer v${INSTALLER_VERSION}${NC}"
  echo -e "${BLUE}================================================================${NC}"; echo ""
}
ask() {  # ask "Question" default -> REPLY
  local q="$1" d="${2:-}"
  if $UNATTENDED; then REPLY="$d"; return; fi
  read -r -p "$q${d:+ [$d]}: " REPLY; REPLY="${REPLY:-$d}"
}
yesno() { ask "$1 (y/n)" "${2:-y}"; [[ "$REPLY" =~ ^[Yy] ]]; }

show_help() { sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; }
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help) show_help; exit 0 ;;
      -v|--version) echo "$INSTALLER_VERSION"; exit 0 ;;
      -d|--dir) INSTALL_DIR="$2"; shift ;;
      -m|--mode) MODE="$2"; shift ;;
      -u|--unattended) UNATTENDED=true ;;
      --skip-docker-install) SKIP_DOCKER_INSTALL=true ;;
      --allow-no-avx2) ALLOW_NO_AVX2=true ;;
      --validate) ACTION=validate ;;
      --reset-admin) ACTION=reset-admin; [[ "${2:-}" != "" && "${2:-}" != -* ]] && { ACTION_ARGS=("$2"); shift; } ;;
      --configure-sso) ACTION=configure-sso ;;
      --desktop-config) ACTION=desktop-config; while [[ "${2:-}" != "" && "${2:-}" != -* && ${#ACTION_ARGS[@]} -lt 2 ]]; do ACTION_ARGS+=("$2"); shift; done ;;
      --add-user) ACTION=add-user; while [[ "${2:-}" != "" && "${2:-}" != -* && ${#ACTION_ARGS[@]} -lt 3 ]]; do ACTION_ARGS+=("$2"); shift; done ;;
      *) die "Unknown option: $1 (see --help)" ;;
    esac; shift
  done
}

# Product renamed to GT Log Server in 0.5.0. Installations made before keep their directory, volume, LUKS and tunnel
# names (gt-obs) so that re-running the installer or upgrading never orphans their data.
resolve_names() {
  if [[ -z "$INSTALL_DIR" ]]; then
    if [[ -d /opt/gt-obs && ! -d /opt/gt-log ]]; then INSTALL_DIR=/opt/gt-obs; else INSTALL_DIR=/opt/gt-log; fi
  fi
  local saved=""
  [[ -f "$INSTALL_DIR/.env" ]] && saved=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' "$INSTALL_DIR/.env" | tail -1)
  if [[ -n "$saved" ]]; then STACK_NAME="$saved"
  elif [[ -f "$INSTALL_DIR/.env" || "$INSTALL_DIR" == /opt/gt-obs || -e /var/lib/gt-obs/pgdata.img ]]; then STACK_NAME=gt-obs
  else STACK_NAME=gt-log; fi
  [[ "$STACK_NAME" == gt-obs ]] && info "Existing installation from before the rename: keeping the names gt-obs and $INSTALL_DIR"
  return 0
}

# ---------- checks ----------
check_root() { [[ $EUID -eq 0 ]] || die "Please run as root: sudo $0"; }
check_os() {
  [[ -f /etc/os-release ]] || die "Cannot detect the operating system"
  . /etc/os-release
  case "$ID" in ubuntu|debian) ok "Operating system: $PRETTY_NAME" ;; *) warn "Tested on Ubuntu and Debian; found $PRETTY_NAME. Continuing." ;; esac
  case "$(uname -m)" in x86_64|aarch64) ok "Architecture: $(uname -m)" ;; *) die "Unsupported architecture $(uname -m)" ;; esac
}
check_resources() {
  local ram_gb disk_gb
  ram_gb=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
  disk_gb=$(df -BG --output=avail "$(dirname "$INSTALL_DIR")" | tail -1 | tr -dc '0-9')
  [[ ${ram_gb:-0} -ge $MIN_RAM_GB ]] && ok "Memory: ${ram_gb} GB" || warn "Memory: ${ram_gb} GB (recommended ${MIN_RAM_GB} GB+)"
  [[ ${disk_gb:-0} -ge $MIN_DISK_GB ]] && ok "Free disk: ${disk_gb} GB" || die "Free disk: ${disk_gb} GB (need ${MIN_DISK_GB} GB+)"
}

# 0.6.4: the Deployment country lock binds the server to this host by its machine ID (/etc/machine-id, mounted read-only
# into the app container). Make sure the host has one.
check_machine_id() {
  if [[ -s /etc/machine-id ]]; then ok "Host machine ID present (used to bind the server to this host)"; return 0; fi
  if command -v systemd-machine-id-setup >/dev/null 2>&1; then systemd-machine-id-setup >/dev/null 2>&1 || true; fi
  if [[ ! -s /etc/machine-id ]] && command -v dbus-uuidgen >/dev/null 2>&1; then dbus-uuidgen > /etc/machine-id 2>/dev/null || true; fi
  [[ -s /etc/machine-id ]] && ok "Host machine ID created" || die "This host has no /etc/machine-id. Create one with: sudo systemd-machine-id-setup"
}

# The embedded DuckDB engine (streaming to object storage, archive reads) needs an x86-64 CPU with AVX2. On a CPU that
# does not report it, the engine crashes with "Illegal instruction" (exit code 132). Virtual machines often hide AVX2
# behind a generic CPU type, so say so up front, before anything is installed. (0.6.1)
check_cpu() {
  [[ "$(uname -m)" == "x86_64" ]] || return 0
  local flags; flags=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null || true)
  [[ -n "$flags" ]] || { warn "Could not read the CPU features; continuing"; return 0; }
  if [[ " $flags " == *" avx2 "* ]]; then ok "CPU supports AVX2"; return 0; fi
  NO_AVX2=true
  echo ""; err "This machine's CPU does not report AVX2."
  echo "  GT Log Server's streaming and archive engine (DuckDB) needs it, and would stop with 'Illegal instruction' (exit code 132)."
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

# ---------- files ----------
place_files() {
  local here; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  mkdir -p "$INSTALL_DIR"
  if [[ -f "$here/docker-compose.yml" && -f "$here/package.json" ]]; then
    if [[ "$here" != "$INSTALL_DIR" ]]; then
      info "Copying server files to $INSTALL_DIR"
      tar -C "$here" --exclude=node_modules --exclude=.git --exclude=secrets --exclude=certs --exclude=.env -cf - . | tar -C "$INSTALL_DIR" -xf -
    fi
  else
    info "Downloading server files to $INSTALL_DIR"
    git clone --depth 1 "$SOURCE_REPO" "$INSTALL_DIR/src.tmp" >/dev/null 2>&1 || die "Could not download $SOURCE_REPO"
    cp -a "$INSTALL_DIR/src.tmp/." "$INSTALL_DIR/" && rm -rf "$INSTALL_DIR/src.tmp"
  fi
  mkdir -p "$INSTALL_DIR/secrets" "$INSTALL_DIR/certs/db" "$INSTALL_DIR/certs/https"
  # Host side: only root can enter secrets/. Inside the containers the files must be readable by the
  # postgres (uid 999) and node (uid 1000) users, so the files themselves are 644 behind a 700 directory.
  chmod 700 "$INSTALL_DIR/secrets"
  ok "Files in place"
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
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=GT Log Server DB CA" -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null
  openssl req -newkey rsa:3072 -nodes -subj "/CN=db" -keyout "$d/server.key" -out "$d/server.csr" 2>/dev/null
  printf 'subjectAltName=DNS:db\nextendedKeyUsage=serverAuth\n' > "$d/ext.cnf"
  openssl x509 -req -in "$d/server.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 3650 -extfile "$d/ext.cnf" -out "$d/server.crt" 2>/dev/null
  rm -f "$d/server.csr" "$d/ext.cnf"; mv "$d/ca.key" "$INSTALL_DIR/secrets/db-ca.key"; chmod 600 "$INSTALL_DIR/secrets/db-ca.key"
  chown 999:999 "$d/server.key"; chmod 600 "$d/server.key"; chmod 644 "$d/server.crt" "$d/ca.crt"
  ok "Database TLS certificate created (TLS 1.3, verified by the app)"
}

# ---------- encryption at rest: LUKS volume for PostgreSQL ----------
setup_encrypted_volume() {
  local choice="${OBS_ENCRYPT_VOLUME:-}"
  echo ""; info "Encryption at rest"
  echo "  Record contents are always encrypted by the server (AES-256-GCM)."
  echo "  You can also put the whole database on an encrypted disk volume (LUKS2)."
  echo "  If this machine already uses full-disk encryption, you can skip this."
  if [[ -z "$choice" ]]; then yesno "Create an encrypted volume for the database?" "y" && choice=yes || choice=no; fi
  [[ "$choice" == "yes" ]] || { warn "Skipping the encrypted volume (database files rely on the host disk's own encryption)"; return; }
  local img="/var/lib/$STACK_NAME/pgdata.img" mnt="/var/lib/$STACK_NAME/pgdata" keyf="/etc/$STACK_NAME/luks.key" name="$STACK_NAME-pgdata" size
  if mountpoint -q "$mnt"; then ok "Encrypted volume already mounted at $mnt"; OBS_PGDATA="$mnt/data"; return; fi
  ask "Size of the encrypted volume in GB" "${OBS_VOLUME_GB:-50}"; size="$REPLY"
  mkdir -p "/var/lib/$STACK_NAME" "/etc/$STACK_NAME" "$mnt"; chmod 700 "/etc/$STACK_NAME"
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
  grep -q "^$name " /etc/crypttab 2>/dev/null || echo "$name $img $keyf luks" >> /etc/crypttab
  grep -q " $mnt " /etc/fstab || echo "/dev/mapper/$name $mnt ext4 defaults,nofail 0 2" >> /etc/fstab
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
  local dns; dns=$(jq -nc --arg n "$OBS_HOSTNAME" --arg c "$target" '{type:"CNAME", name:$n, content:$c, proxied:true, comment:"GT Log Server"}')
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
setup_ip_mode() {
  echo ""; info "IP address / LAN mode (HTTPS with TLS 1.3, served directly)"
  local ip="${OBS_IP:-}"; [[ -n "$ip" ]] || { ask "IP address or DNS name Desktop apps will use" "$(hostname -I 2>/dev/null | awk '{print $1}')"; ip="$REPLY"; }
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
  PUBLIC_URL="https://$ip:8088"; TRUST_PROXY=false; BIND=0.0.0.0
  if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow 8088/tcp >/dev/null && ok "Opened port 8088 in ufw"; fi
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
  sed -i "s#^OBS_PUBLIC_URL=.*#OBS_PUBLIC_URL=$PUBLIC_URL#; s#^OBS_TRUST_PROXY=.*#OBS_TRUST_PROXY=$TRUST_PROXY#" "$env"
  {
    echo ""; echo "# written by install.sh $(date -Iseconds)"
    echo "COMPOSE_PROJECT_NAME=$STACK_NAME"
    echo "OBS_BIND=$BIND"
    [[ -n "${OBS_PGDATA:-}" ]] && echo "OBS_PGDATA=$OBS_PGDATA"
    if [[ "$MODE" == "ip" ]]; then echo "OBS_TLS_CERT=/https/server.crt"; echo "OBS_TLS_KEY=/https/server.key"; fi
    if [[ ${#BACKUP_ENV[@]} -gt 0 ]]; then printf '%s\n' "${BACKUP_ENV[@]}"; fi
  } >> "$env"
  chmod 600 "$env"
  ok "Settings written to $env"
}

start_services() {
  cd "$INSTALL_DIR"
  local profile=(); [[ "$MODE" == "cloudflare" ]] && profile=(--profile cloudflare)
  PROFILE=("${profile[@]}"); PORT=8088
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
  die "Install stopped. If the log above shows the server listening, run: curl -k $scheme://127.0.0.1:$port/healthz"
}

create_systemd_service() {
  # the unit was called gt-obs.service before the rename; replace it so the stack is not started twice
  if [[ -f /etc/systemd/system/gt-obs.service ]]; then
    systemctl disable gt-obs.service >/dev/null 2>&1 || true; rm -f /etc/systemd/system/gt-obs.service; info "Replaced gt-obs.service with gt-log.service"
  fi
  cat > /etc/systemd/system/gt-log.service <<UNIT
[Unit]
Description=GT Log Server
Requires=docker.service
After=docker.service network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/docker compose $( [[ "$MODE" == "cloudflare" ]] && echo "--profile cloudflare" ) up -d
ExecStop=/usr/bin/docker compose $( [[ "$MODE" == "cloudflare" ]] && echo "--profile cloudflare" ) down
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload; systemctl enable gt-log.service >/dev/null 2>&1
  ok "Starts automatically at boot (gt-log.service)"
}

show_result() {
  echo ""; echo -e "${GREEN}================================================================${NC}"
  echo -e "${GREEN}  GT Log Server is running${NC}"
  echo -e "${GREEN}================================================================${NC}"
  echo ""
  echo "  Web console and Desktop address:  $PUBLIC_URL"
  echo "  Desktop apps send to:             $PUBLIC_URL/v1/ingest  (HTTPS, TLS 1.3)"
  show_cert
  echo "  Easiest way to connect a Desktop app: console, Connect Desktop, Create Desktop config (or sudo ./install.sh --desktop-config)"
  echo ""
  if [[ "${ADMIN_SHOWN:-false}" == "true" ]]; then
    echo "  Next step: open $PUBLIC_URL and sign in as ${ADMIN_EMAIL:-the super admin} with the password shown above (shown once; scroll up)."
    echo "  Lost it? sudo ./install.sh --reset-admin"
  else
    echo "  Next step: open $PUBLIC_URL and sign in with your super admin account (new password: sudo ./install.sh --reset-admin)."
  fi
  echo "  The setup guide then walks you through object storage (with a connection test), streaming, encryption, backups,"
  echo "  more users, single sign-on and your first Desktop API key. Add users in Settings, or: sudo ./install.sh --add-user"
  echo "  Check everything any time:  sudo ./install.sh --validate"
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
# Reads what install.sh wrote to .env so these actions work any time after the install.
load_install() {
  [[ -f "$INSTALL_DIR/.env" && -f "$INSTALL_DIR/docker-compose.yml" ]] || die "No installation found in $INSTALL_DIR. Run: sudo ./install.sh"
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

# Checks the installation end to end and can be rerun at any time: sudo ./install.sh --validate
# Exit code 0 when nothing failed. Prints no secrets.
validate_install() {
  VAL_PASS=0; VAL_FAIL=0; VAL_WARN=0
  echo ""; echo -e "${BLUE}Validating GT Log Server ($INSTALL_DIR, ${MODE} mode, $PUBLIC_URL)${NC}"; echo ""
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
    else v_fail "No active super admin with a password" "Run: sudo ./install.sh --reset-admin"; fi
  else v_fail "Could not list users" "$out"; fi
  # 10 deployment country lock and host binding (0.6.4)
  if out=$(dc exec -T app node src/cli.js deployment 2>&1) && grep -q '"locked"' <<<"$out"; then
    if grep -q '"locked":true' <<<"$out"; then
      if grep -q '"matches":true' <<<"$out" && grep -q '"signed":true' <<<"$out"; then v_pass "Deployment country locked: $(echo "$out" | jq -r '"\(.countryName) (\(.modeLabel)), bound to this host, since \(.lockedAt)"' 2>/dev/null || echo yes). It can never be changed."
      else v_fail "Deployment lock does not match this host or its signature" "The server refuses to run here. A server cannot be moved: install a new one and restore a backup into it."; fi
    else v_warn "Deployment country is not locked yet. Sign in to the console as the super admin and finish Settings, Deployment country."; fi
  else v_fail "Could not read the deployment lock" "$out"; fi
  # 11 audit chain
  if out=$(dc exec -T app node src/cli.js verify 2>&1) && grep -q '"ok": true' <<<"$out"; then v_pass "Audit hash chain verifies ($(echo "$out" | sed -n 's/.*"checked": \([0-9]*\).*/\1/p') records)"; else v_fail "Audit hash chain check failed" "$(echo "$out" | head -3)"; fi
  echo ""
  if [[ $VAL_FAIL -eq 0 ]]; then echo -e "${GREEN}All checks passed${NC} ($VAL_PASS passed, $VAL_WARN note(s)). Run again any time: sudo ./install.sh --validate"; return 0; fi
  echo -e "${RED}$VAL_FAIL check(s) failed${NC} ($VAL_PASS passed). Fix the items above and run: sudo ./install.sh --validate"; return 1
}

# Shows a one-time secret on this terminal only. It is written to /dev/tty, so it is not in a redirected install log or in
# a transcript of stdout. With no terminal (unattended runs) it goes to a root-only file and the file name is printed.
show_once() {  # show_once "<label>" "<secret>"
  if { : >/dev/tty; } 2>/dev/null; then printf '%s\n' "$1" >/dev/tty; return 0; fi
  local f="$INSTALL_DIR/secrets/first-admin-password.txt"; ( umask 077; printf '%s\n' "$2" > "$f" ); chmod 600 "$f"
  echo "  No terminal to show it on. Saved, readable by root only, in: $f  (delete it after you have signed in)"
}

# Creates the super admin if there is none; with reset=true (or --reset-admin) sets a new password. The server generates
# the password, stores only a scrypt hash, and the installer prints it once. Nothing is written to a log or the audit trail.
setup_admin() {  # setup_admin [reset-email]
  local email="${1:-${OBS_ADMIN_EMAIL:-}}" out pw
  if [[ -z "$email" ]]; then
    local existing; existing=$(dc exec -T app node src/cli.js list-users 2>/dev/null | awk -F'\t' '$2=="admin" && $3=="active" && $4=="password" {print $1; exit}' || true)
    if [[ -n "$existing" ]]; then email="$existing"; else
      echo ""; echo "  Super admin sign-in. Use the email you will sign in with; a real company address also lets single sign-on match it later."
      ask "Super admin email" "admin@gt-log.local"; email="$REPLY"
    fi
  fi
  if [[ "${ACTION:-}" == "reset-admin" ]]; then
    out=$(dc exec -T app node src/cli.js reset-password "$email" 2>&1) || { if grep -q 'no such user' <<<"$out"; then out=$(dc exec -T app node src/cli.js ensure-admin "$email" 2>&1) || die "Could not create the super admin: $out"; else die "Could not reset the password: $out"; fi; }
  else
    out=$(dc exec -T app node src/cli.js ensure-admin "$email" 2>&1) || die "Could not create the super admin: $out"
  fi
  pw=$(sed -n 's/^PASSWORD //p' <<<"$out")
  if [[ -z "$pw" ]]; then ok "Super admin already exists: $email (password unchanged). To set a new one: sudo ./install.sh --reset-admin"; ADMIN_SHOWN=false; return 0; fi
  ADMIN_SHOWN=true; ADMIN_EMAIL="$email"
  show_once "$(printf '\n  ================ SUPER ADMIN LOGIN (shown once) ================\n    Address:   %s\n    Username:  %s\n    Password:  %s\n    You will be asked to choose a new password at first sign-in.\n  ================================================================\n' "$PUBLIC_URL" "$email" "$pw")" "$pw"
  ok "Super admin ready: $email (the password is stored only as a hash in the database)"
}

add_user_cli() {
  local email="${ACTION_ARGS[0]:-}" role="${ACTION_ARGS[1]:-}" name="${ACTION_ARGS[2]:-}"
  [[ -n "$email" ]] || { ask "Email of the new user" ""; email="$REPLY"; }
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
  pw="${GTLOG_CONFIG_PASSPHRASE:-}"
  if [[ -z "$pw" ]] && ! $UNATTENDED; then read -r -s -p "Passphrase (at least 12 characters; press Enter to generate one): " pw; echo ""; fi
  # the passphrase goes on stdin, never on a command line
  out=$(printf '%s' "$pw" | dc exec -T app node src/cli.js desktop-config "$label" "$days" --passphrase-stdin 2>&1) || die "Could not create the config: $out"
  pw=""
  mkdir -p "$dir"; chmod 700 "$dir"
  name=$(jq -r .fileName <<<"$out"); ( umask 077; jq -r .file <<<"$out" > "$dir/$name" ); chmod 600 "$dir/$name"
  ok "Desktop config saved: $dir/$name (valid until $(jq -r .expires <<<"$out"), works once)"
  gen=$(jq -r '.passphrase // empty' <<<"$out")
  if [[ -n "$gen" ]]; then show_once "$(printf '\n  ================ DESKTOP CONFIG PASSPHRASE (shown once) ================\n    File:        %s\n    Passphrase:  %s\n    Send the file, and tell the passphrase separately (phone or in person).\n  =========================================================================\n' "$dir/$name" "$gen")" "$gen"; else echo "  Passphrase: the one you typed."; fi
  echo "  In GT Edge Desktop: Observability, GT Log Server, Import config."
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
  if [[ "$MODE" == "ip" ]]; then port=":8088"; else port=""; fi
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
    echo "# written by install.sh --configure-sso $(date -Iseconds). The client secret is in secrets/oidc_client_secret."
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

menu() {
  echo "What would you like to do?"
  echo "  1) Install or upgrade"
  echo "  2) Validate the installation (checks everything, can be run any time)"
  echo "  3) Show a new super admin password (resets it)"
  echo "  4) Add a user"
  echo "  5) Create a GT Edge Desktop config file"
  echo "  6) Set up Google Workspace sign-in"
  echo "  7) Quit"
  ask "Choose" "1"
  case "$REPLY" in 2) ACTION=validate ;; 3) ACTION=reset-admin ;; 4) ACTION=add-user ;; 5) ACTION=desktop-config ;; 6) ACTION=configure-sso ;; 7) exit 0 ;; *) ACTION="" ;; esac
}

run_action() {
  resolve_names; check_root
  command -v docker >/dev/null || die "Docker is not installed. Run: sudo ./install.sh"
  load_install
  case "$ACTION" in
    validate) validate_install ;;
    reset-admin) setup_admin "${ACTION_ARGS[0]:-}" ;;
    add-user) add_user_cli ;;
    desktop-config) desktop_config_cli ;;
    configure-sso) configure_sso ;;
  esac
}

main() {
  parse_args "$@"
  resolve_names
  header
  if [[ -z "$ACTION" && ! $UNATTENDED && -t 0 && -f "$INSTALL_DIR/.env" ]]; then menu; fi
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
  setup_encrypted_volume
  gen_secrets
  gen_db_certs
  if [[ "$MODE" == "cloudflare" ]]; then setup_cloudflare; else setup_ip_mode; fi
  setup_backup
  write_env
  start_services
  create_systemd_service
  ADMIN_SHOWN=false; setup_admin
  validate_install || warn "Some checks failed. Details above; run again any time with: sudo ./install.sh --validate"
  show_result
}
# Run main only when executed (tests source this file to exercise the functions).
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
