# Shoe archive

All paths in this guide start with `/auth/browser`. Use the same origin as Vue, send cookies and set `X-Kicks-Client: web` and `X-Timezone` to the browser timezone. JSON request bodies use `Content-Type: application/json`. The public catalog can be fetched without cookies. See [authentication](authentication.md) for account verification and the separate bearer API.

## Catalog and events

| Method and path | Access | Success |
| --- | --- | --- |
| GET /products | Public | 200 with `{total, products}` in publication inventory order |
| GET /products/:id | Public | 200 with one preview card, no visit recorded |
| POST /products/:id/views | Public with client header | 200 with `{product, recorded}` |
| GET /history/:id/:language | Reader | 200 with `{history}` and one full-text request recorded |
| GET /saved | Reader | 200 with an array of saved IDs, most recent first |
| PUT /saved/:id | Reader | 204 after saving a published model, safe to repeat |
| DELETE /saved/:id | Reader | 204 after removing a bookmark, safe to repeat |

The list supports `q` (case-insensitive substring of model, brand, designer, year, category or English edition), exact `brand` and `category`, `limit` (1–100, default 50) and `offset` (0–1,000,000). An empty page retains the matching total. Example:

```sh
curl 'http://127.0.0.1:3000/auth/browser/products?category=court&limit=10'
curl 'http://127.0.0.1:3000/auth/browser/products/jordan-1'
curl -X POST 'http://127.0.0.1:3000/auth/browser/products/jordan-1/views' \
  -H 'Content-Type: application/json' -H 'X-Kicks-Client: web' \
  -d '{"eventId":"e6ba1617-2461-4288-855d-d55d5d71d9b2","language":"en"}'
```

A product carries `id`, brand `name`, `model`, `label`, `year`, `designer`, `category`, `image`, `source`, display fields and `copy`. The `en`, `fr` and `rw` entries in `copy` include only a preview in their history field. Missing translations fall back to English. The brand directory, recent additions, carousel and filters use this same inventory. Vue loads pages of 100 once per page load and filters them locally.

A visit means a detail page opened, including reloads and returns after login. Generate a fresh UUID v4 for each navigation. Retry the same visit with its original UUID. Duplicates return `recorded: false`. A full read means the server supplied a full history, including language changes. It does not measure completion, unique visitors, time spent or carousel impressions. Automated requests can count. Failed requests, blocked network calls and rate-limited events may be missing. No reader ID, IP or fingerprint is stored in the event table.

Each successful event insert and lookup runs in one PostgreSQL statement before the response. There is no analytics queue. Sessions and writes are checked on the server. The IP limit is 120 visits per minute. A 429 includes `Retry-After`. Configure trusted proxy addresses before serving multiple readers through a proxy.

## Account controls

| Method and path | Request | Success |
| --- | --- | --- |
| POST /login | email, password | 200 with user and cookies or 202 with otpRequired |
| POST /verify | email, six-digit code | 200 with user and cookies |
| POST /session | empty JSON object | 200 with user or null, rotates expired access credentials |
| GET /sessions | signed-in browser | 200 with device IDs, names, lastSeenAt and current flags |
| DELETE /sessions/:id | owned session UUID | 204, session revoked |
| POST /password/change | currentPassword, newPassword | 204, all devices signed out |
| POST /logout | empty JSON object | 204, local session revoked and cookies cleared |
| POST /logout/all | empty JSON object | 204, sessions and trusted devices cleared |

## Editor access and imports

Set `ARCHIVE_EDITOR_IDS` on the server to a comma-separated list of verified user UUIDs. The default grants no access. Determine the UUID from the trusted users table or the verified session response, restart the server and reload My account. The server rechecks permission for each editor action. Client-submitted roles cannot grant access.

1. Open **My account → Archive editor → Add a shoe**. Enter a stable, lowercase hyphenated ID.
2. Enter the facts manually or select a saved HTML or JSON-LD file under 5 MB from an authorized source. Vue extracts the first Product record, including records inside an @graph. It reads brand, model, date, material, category and HTTPS source when present. It does not execute markup, fetch URLs or copy descriptions. Check each value against the source.
3. Supply a four-view image already hosted under the frontend’s `public/images` directory. Use the relative URL `/images/name.png` (also jpg or webp). The image should contain outer, inner, front and heel views in a 2×2 grid.
4. Write the English history and optional translations. Save a draft with Publish unchecked. Check Publish to make the entry visible. Uncheck it to withdraw an entry without deleting its analytics. Reload the archive to see changes made in another browser.

| Method and path | Success |
| --- | --- |
| GET /editor/stats | 200 with per-model id, label, published, revision, views, reads and rolling lastDayViews, including zero-count models |
| GET /editor/products/:id | 200 with the editable record and current revision, without a read event |
| PUT /editor/products/:id | 200 with id and new revision. Send the entire record. |

Use revision zero for creation. For edits, fetch the latest record and retain its revision. A 409 means another version exists. Reload and reconcile before resubmitting. New previews use the first half of the words rounded up. Enter a four-digit year or `Unknown`. Body example for a draft:

```json
{
  "revision": 0,
  "published": false,
  "name": "Example",
  "model": "Runner",
  "year": "Unknown",
  "designer": "Unknown",
  "category": "running",
  "color": "#835931",
  "image": "/images/example-views.png",
  "source": "https://example.org/runner",
  "copy": {
    "en": {
      "title": "A training shoe",
      "edition": "Brown",
      "history": "Replace this example with an original account supported by the source.",
      "detail": "",
      "phrase": "",
      "material": "",
      "signature": ""
    }
  }
}
```

## Errors and operations

400 indicates validation failure. 401 requires session restoration or sign-in. 403 indicates a missing browser header, insufficient privileges or an unverified login. 404 means the resource or language is unavailable. Unpublished entries are hidden from public and reader routes. 409 signals an edit conflict. 429 means slow down. Responses carry `Cache-Control: no-store`.

Run `pnpm db:init` locally to apply `db/schema.sql` followed by `db/archive-seed.sql`. Repeating the seed leaves existing records intact. The archive is independent of the legacy price and stock table. Events persist until removed by the database operator. Establish an event retention policy and monitor aggregate query cost as traffic grows.
