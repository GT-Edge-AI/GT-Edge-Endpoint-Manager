# Tamper hardening and code integrity (0.6.5)

## What is checked

Every release carries `release/manifest.json`, the SHA-256 of every code file (server code, console, migrations, scripts, installer, container definitions), and `release/manifest.sig`, an Ed25519 signature by the GT Edge release key. Only the public half of that key is in the release (`release/trusted-keys.json`); the private key is never on a server.

The server checks its own files against the manifest when it starts and every 5 minutes (`OBS_INTEGRITY_INTERVAL_SECONDS`). The result is one of:

- **Verified**: signed by a trusted release key and every file matches.
- **Not verifiable**: no signed manifest (a development checkout). Set `OBS_REQUIRE_SIGNED_RELEASE=true` to refuse to start in this case.
- **Tampering detected**: the signature does not verify, or a file was changed, removed or added.

On tampering, at start the server refuses to run (`OBS_TAMPER_MODE=refuse`, the default) or starts in read-only alert mode (`OBS_TAMPER_MODE=readonly`, for investigation). Found while running, it switches to read-only alert mode: it accepts no data and no changes (HTTP 423; ingest answers 503 with `serverIntegrity: "tampered"`), and the console shows a red banner. Every change of state is written to the hash-chained audit trail, shown under **Integrity**, and returned to Desktop apps as `serverIntegrity` on every ingest and profile sync, so they can stop sending and warn the user.

`sudo ./install-gt-edge-endpoint-manager.sh --validate` runs the same check, compares the installer and container definitions on the host with the manifest, and checks the hardening below.

## Hardening

- **Installed code is read-only.** The installer makes the code in `/opt/gt-edge-em` owned by root and read-only, and on Linux marks it immutable (`chattr +i`), so even root must remove the flag on purpose before changing a file. The installer removes and restores the flag around an upgrade. Secrets, certificates, settings and data stay writable.
- **Read-only containers.** The app container runs with a read-only root file system, as the unprivileged `node` user, with no Linux capabilities and `no-new-privileges`. Temporary files go to a small tmpfs and a dedicated volume. The database and tunnel containers also run with `no-new-privileges`.
- **Hardened boot unit (Linux).** `gt-edge-endpoint-manager.service` runs with `NoNewPrivileges`, `ProtectSystem=strict` (only the install folder is writable), `ProtectHome=read-only`, `PrivateTmp` and kernel protections.
- **macOS.** Code owned by root and read-only (Docker on a Mac runs as the signed-in user, who owns only the data folders). There is no `chattr` and no systemd; launchd starts the stack. See [MACOS.md](MACOS.md).

## The honest limits

This makes tampering much harder and always visible, but it cannot make a machine trust itself. Someone with root (or administrator) access to the host can remove the immutable flag, change the code **and** the checker or the trusted key list, rebuild the image, or change the database directly. What protects you then is outside this server:

- the audit trail's hash chain, which you can verify from an export or a backup on another machine (`scripts/verify-export.js`),
- Desktop apps, which check profile signatures against the key they enrolled with (GT Edge Desktop 4.3.66+),
- backups and streaming to object storage you control separately,
- limiting who has root on the host, and watching for the `integrity.*` audit entries and SIEM forwarding.

Compare the release key ID shown under **Integrity** with the one published in the repository README of [GT-Edge-AI/GT-Edge-Endpoint-Manager](https://github.com/GT-Edge-AI/GT-Edge-Endpoint-Manager).

## Release signing (GT Edge release manager)

On a trusted machine, never on a server:

```bash
node scripts/release-manifest.js build
node scripts/release-manifest.js sign --key-file <release-key.pem>    # or --key-env NAME in CI
node scripts/release-manifest.js verify
```
