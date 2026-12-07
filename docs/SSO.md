# Single sign-on for the web console

The console supports **OpenID Connect** (authorization code flow with PKCE). That covers Google Workspace, Microsoft Entra ID (Azure AD), Okta and most other identity providers. **SAML is not built in yet**; providers that only speak SAML can usually be bridged with an OIDC front (for example Okta, Entra ID or Keycloak).

### Google Workspace from the installer (0.6.3, easiest)

```bash
sudo ./install-gt-edge-endpoint-manager.sh --configure-sso
```

It asks for the server's host name (Google only accepts names that end in a public domain, for example `logs.gtedge.ai`; an internal DNS record pointing at the server is fine, an IP address is not), then shows the exact **Authorized redirect URI** to add to your Google OAuth client:

```
https://logs.gtedge.ai:8088/auth/oidc/callback
```

Create the client yourself in Google Cloud console: APIs & Services, Credentials, Create credentials, OAuth client ID, type **Web application**, set the consent screen to **Internal**. Paste the client ID and secret when asked, and the allowed domain (for example `gtedge.ai`). The installer makes a certificate that covers the host name (and keeps the IP address), stores the settings in `secrets/sso.env` and the secret in `secrets/oidc_client_secret` (root only), and restarts the server.

New people from the allowed domain are added as **waiting for approval** at their first sign-in. An admin approves them in Settings, Users and roles (choose the role, press Approve). The super admin password and the setup token keep working as emergency sign-ins.

### In the web console (0.4.0)

Settings → **Single sign-on** shows the **redirect URI** to register with your provider (`https://<your server>/auth/oidc/callback`). Enter the issuer address, client ID and client secret, the button label, the allowed email domains and the role that people from those domains get (auditor by default), press **Test provider**, then **Save**. The sign-in page offers the provider immediately; no restart is needed. People listed under Settings → **Users and roles** (added with "signs in with single sign-on only") get the role set there. The client secret is stored encrypted with the master key and never shown again. Every change and test is written to the audit log.

### Server settings (optional overrides)

Values set in `/opt/gt-edge-em/.env` win over the console and are shown there as "set by server" (run `docker compose up -d` after changing them):

```bash
OBS_OIDC_ISSUER=…
OBS_OIDC_CLIENT_ID=…
OBS_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret   # or OBS_OIDC_CLIENT_SECRET=…
OBS_OIDC_PROVIDER_NAME=Google Workspace                        # button label
OBS_OIDC_ALLOWED_DOMAINS=example.com                           # people with an email in these domains (role: OBS_OIDC_DOMAIN_ROLE)
OBS_OIDC_DOMAIN_ROLE=approval                                  # 0.6.3: approval (an admin approves each new person), or admin, auditor, security (default admin when domains are set here)
OBS_OIDC_ALLOWED_EMAILS=it-lead@partner.org                    # admins: extra individual addresses
OBS_OIDC_AUDITOR_EMAILS=auditor@cpa-firm.com                   # read-only: search, verify, export, read conversation text
OBS_OIDC_SECURITY_EMAILS=secops@example.com                     # events and access logs, without conversation text
```

(For a client secret file, add it under `secrets:` in `docker-compose.yml` like the others.)

| Provider | `OBS_OIDC_ISSUER` | Notes |
|---|---|---|
| Google Workspace | `https://accounts.google.com` | Google Cloud console → APIs & Services → Credentials → OAuth client ID (Web application). Restrict with the allowed domains. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | App registrations → New registration → Web redirect URI; create a client secret. Add the `email` optional claim, or users sign in with their UPN. |
| Okta | `https://<org>.okta.com` or `https://<org>.okta.com/oauth2/default` | Applications → Create App Integration → OIDC → Web Application. |
| Others (Keycloak, Authentik, JumpCloud, Ping …) | the issuer URL whose `/.well-known/openid-configuration` exists | |

Notes:

- Accounts with `email_verified: false` are refused. Everyone not in the allowed lists is refused, and the refusal is written to the admin audit log.
- Sessions last `OBS_SESSION_HOURS` (12 by default) and are stored hashed in PostgreSQL.
- The local admin token login stays available as a break-glass path. Turn it off with `OBS_LOCAL_ADMIN_LOGIN=false` once SSO works. The admin token still works as a bearer token for scripts.
