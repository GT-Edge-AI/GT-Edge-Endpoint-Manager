# Content Configuration (0.6.7.5)

A Content Configuration file turns a GT Edge Desktop into an app the Endpoint Manager can update: new menus, sub menus, feature switches, settings and branding, pushed to every assigned Desktop with no work for the user.

## The flow

1. Build and tune a GT Edge Desktop app for a customer.
2. In that Desktop: **Settings, Content Configuration, Export**. It saves `<name>.gtedge-content.json` (unsigned, with a content digest).
3. In the Endpoint Manager: **Content** tab, **Upload Content Configuration**. The server checks the file, gives it an id (`cc_…`) and a version, and signs it with its config signing key (the same Ed25519 key that signs `.gtedge-config` files and profiles).
4. **Assign** it to `all`, a Group (`group:<id>`, the Config push groups), a user (`user:<email>`) or one Desktop (`host:<device id>`), optionally leaving out single Desktops. The most specific assignment wins: Desktop, then user, then Group, then all.
5. Every assigned Desktop that is online is told straight away and updates while it is open. Desktops that were offline get it when they next connect.
6. Upload a new version at any time (**Upload new version**); it goes out the same way.

## How it travels

- **Push over the Desktop's own connection.** A managed Desktop keeps one outbound HTTPS connection open: `GET /v1/content/stream` (server-sent events, device API key). The server sends `event: content` with `{configId, version, digest}` when the Desktop connects and whenever an upload, assignment or archive changes what it should have. A keep-alive comment is sent every 25 seconds so proxies keep the connection open. The Endpoint Manager never opens a connection to a computer, so nothing is opened on endpoints.
- **Fetch.** The Desktop then calls `GET /v1/content` (with `If-None-Match` from the last answer; `304` when nothing changed). The answer is `{configId, version, digest, etag, content}` where `content` is the signed file, or `null` when nothing is assigned (the Desktop goes back to its built in content).
- **Fallback.** The Desktop also checks `GET /v1/content` when it starts, after every reconnect and every 15 minutes, so a missed event is never a missed update.
- **Report.** After applying, the Desktop calls `POST /v1/content/ack {"configId", "version", "digest", "status", "error", "desktopVersion"}` with status `applied`, `failed`, `rolled_back`, `too_old` or `cleared`.

## File format `gtedge-content/1`

```json
{
  "format": "gtedge-content/1",
  "name": "Chantilly TA", "customer": "Chantilly Schools", "edition": "chantilly", "minDesktopVersion": "4.3.78",
  "exportedAt": "2026-12-09T15:00:00.000Z", "exportedBy": "tom@gtedge.ai",
  "content": {
    "menuMode": "merge",
    "menus": [
      { "id": "research", "ref": "researchBtn", "label": "Ask and cite" },
      { "id": "router", "ref": "routerBtn", "hidden": true },
      { "id": "classroom", "label": "Classroom", "icon": "book", "items": [
        { "id": "plans", "label": "Lesson plans", "action": { "type": "page", "title": "Lesson plans", "markdown": "# Lesson plans" } },
        { "id": "site", "label": "District site", "action": { "type": "link", "url": "https://www.example.org" } },
        { "id": "ta", "label": "Teacher's Assistant", "action": { "type": "agent", "name": "TA" } } ] } ],
    "features": { "research": true, "imageGeneration": false },
    "settings": { "theme": "light", "welcomeTitle": "Welcome" },
    "branding": { "productName": "Teacher's Assistant", "shortName": "TA", "assistantName": "TA", "organizationName": "Chantilly Schools",
      "copyright": "© 2026 Chantilly Schools. All rights reserved.", "colors": { "accent": "#1F5FA8" }, "logo": { "mime": "image/png", "data": "<base64>" } }
  },
  "digest": "<sha256 of the canonical content>",
  "contentId": "cc_…", "version": 3, "issuedAt": "…", "issuer": { "product": "GT Edge Endpoint Manager", "keyId": "…" },
  "signature": { "alg": "Ed25519", "keyId": "…", "signature": "<base64url>" }
}
```

- `contentId`, `version`, `issuedAt`, `issuer` and `signature` are added by the Endpoint Manager. The signature covers `"GTCONTENT1" 0x00` followed by the canonical JSON (sorted keys, no spaces) of everything except `signature`.
- **Menus**: up to 40 top level menus, each with up to 40 sub menu items, two levels deep. An entry with `ref` changes a built in menu item (label, title, icon, hidden, order); an entry without `ref` is new and needs an `action` or sub menu `items`. Actions: `builtin` (open a built in screen), `link` (an https page in the in app browser), `page` (a text page written in Markdown, up to 64 KB), `agent` (open an agent by name), `none` (a heading). `menuMode: "replace"` hides every built in item that the file does not list; `merge` (default) keeps them.
- **Features**: switches by name (`true`/`false`). A switch can only hide or show a part of the app; it never lifts a limit set by the endpoint profile (models, data mode, providers, allow list).
- **Settings**: up to 200 names with text, number or true/false values. Names and values that look like secrets are refused; keys always go through Config push provider keys.
- **Branding**: productName, shortName, assistantName, assistantShortName, welcomeTitle, aboutCredits, organizationName, companyName, copyright, supportContact, colors (accent, accentDark, ink, background as `#RRGGBB`), logo and logoDark (PNG, JPEG, WebP or SVG up to 300 KB; SVG with scripts or outside links is refused). This is where Endpoint Manager branding for GT Edge Desktop, ASUS AI Desktop and the Chantilly app lives, so one shared Desktop core renders every edition.
- Whole file: at most 2 MB. Anything that fails the check is refused at upload with the exact field, so a broken file never reaches a Desktop. Desktops check again before applying.

## On the Desktop

The Desktop applies a file only when it is signed by the Endpoint Manager it is enrolled with. It keeps the last good file; if a new one cannot be applied, it goes back to the last good one, reports `rolled_back` and keeps working. A Desktop with no Endpoint Manager is never changed by any of this and keeps its built in content.

## Console and API

Console: **Content** tab: configurations, versions, assignments, and every Desktop with the version it should have, the version it applied, its status (Applied, Sent, Waiting, Failed, Rolled back, Desktop too old, Built in content), whether it is connected for instant updates, last seen and app version.

API (admin for changes, any signed in role to read): `GET /api/content`, `GET /api/content/status`, `GET /api/content/:id`, `GET /api/content/:id/download[?version=]`, `POST /api/content {"file", "customer", "notes"}`, `POST /api/content/:id/versions {"file", "notes"}`, `PUT /api/content/:id {"name", "customer"}`, `DELETE /api/content/:id` (archive), `PUT /api/content/:id/assignments {"targets", "exclude"}`, `POST /api/content/repush`.

Audit: `content.import`, `content.assign`, `content.rename`, `content.archive`, `content.download`, `content.repush`, `content.apply_failed`.
