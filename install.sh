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
set -euo pipefail

INSTALLER_VERSION="0.6.2"
INSTALL_DIR=""          # default /opt/gt-log; an existing installation in /opt/gt-obs (before the rename) is kept in place
STACK_NAME="gt-log"     # host names: compose project, /var/lib/<name>, /etc/<name>, LUKS mapper, tunnel; gt-obs on older installs
MODE=""
UNATTENDED=false
SKIP_DOCKER_INSTALL=false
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

show_help() { sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'; }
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
  for f in backup_s3_access_key_id backup_s3_secret_access_key; do [[ -e "$INSTALL_DIR/secrets/$f" ]] || write_secret "$f" ""; done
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
  echo ""
  echo "  Next step: open $PUBLIC_URL in a browser and sign in with the setup token:"
  echo "    sudo cat $INSTALL_DIR/secrets/obs_admin_token"
  echo "  The setup guide then walks you through your admin account, object storage (with a connection test),"
  echo "  streaming, encryption, backups, users, single sign-on and your first Desktop API key. No other commands needed."
  echo ""
  echo "  The setup token stays valid as a break-glass sign-in. Restore from backup: docs/BACKUP.md"
  if [[ "${NEW_BACKUP_KEY:-false}" == "true" ]]; then
    warn "Back up $INSTALL_DIR/secrets/backup_keys separately from the backups themselves. Backups cannot be restored without it."
  fi
  if [[ "${NEW_ENC_KEY:-false}" == "true" ]]; then
    warn "Back up $INSTALL_DIR/secrets/obs_encryption_keys somewhere safe and separate from this server."
    warn "Without it, stored records cannot be read or verified. See docs/SECURITY.md."
  fi
}

main() {
  parse_args "$@"
  resolve_names
  header
  check_root; check_os; check_resources; check_cpu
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
  show_result
}
# Run main only when executed (tests source this file to exercise the functions).
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
