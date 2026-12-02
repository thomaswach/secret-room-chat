# Secret Room Chat

End-to-end encrypted, ephemeral chat that runs from a single Node.js file.
The server only ever relays and stores **ciphertext** — it cannot read
message content.

## Features

- **No-password rooms**: open a room by name; the first two participants
  lock it. Invite links carry the room name plus a fingerprint of the
  peer's public key.
- **End-to-end encryption**: ECDH (P-256) key agreement + HKDF-SHA256
  session keys + AES-256-GCM per message, all in the browser via
  WebCrypto. Identity private keys never leave the client. A pure-JS
  fallback crypto implementation (`crypto-fallback.js`) covers browsers
  where WebCrypto is unavailable (e.g. plain-HTTP origins).
- **Ephemeral by design**: ciphertext and page sessions are retained for
  168 hours. Either participant can delete the room's records for both
  sides and the server; the room owner can kick the other participant.
- **File & photo transfer**: chunked, encrypted, up to 100 MB, between
  two online participants.
- **Optional account system**: usernames with scrypt-hashed passwords
  (salted, server-side). The identity private key is wrapped (encrypted)
  with the password on the client before upload, so the server never
  sees it — a forgotten password is unrecoverable by design.
- **Friends**: request/accept flow; friends can open a 1:1 room in one
  tap.
- **Email notifications** (opt-in): a friend message in your pair room
  triggers an email reminder (throttled to one per pair per 30 minutes).
  The same verified email enables account recovery — recovery resets the
  identity key, so old messages become undecryptable.
- **Admin**: accounts listed in `ADMIN_USERS` get an admin section
  (ban/unban, user list, usage panel, force everyone offline). A
  standalone admin entrance (password only, typed into the room field on
  the home page) works even while the account database is down. The
  admin can also delete the entire site (five confirmations; wipes all
  data and leaves a tombstone).

## Architecture

- `server.js` — the whole backend: HTTP API + WebSocket relay
  (`ws`), room/session state, accounts, admin. No build step.
- `public/index.html` — the whole frontend: one self-contained page.
- `crypto-fallback.js` — pure-JS ECDH/HKDF/AES-GCM used when WebCrypto
  is missing.
- Storage: [Upstash](https://upstash.com) Redis over its REST API when
  configured; otherwise a volatile in-memory store (accounts and history
  are lost on restart).
- Mail: Brevo, Resend, or a generic JSON webhook, selected by env.

## Deploy

Requirements: Node.js ≥ 18. For persistent accounts/history you also
need an Upstash Redis database; for email notifications/recovery, a
Brevo (or Resend) account.

```sh
npm install
npm start          # listens on $PORT (default 3000)
```

Serve it behind HTTPS in production (WebCrypto requires a secure
context; the bundled fallback exists for plain-HTTP LAN use).

### Environment variables

| Name | Purpose |
| --- | --- |
| `PORT` | Listen port (default `3000`) |
| `UPSTASH_REDIS_REST_URL` | Upstash Redis REST URL (persistence) |
| `UPSTASH_REDIS_REST_TOKEN` | Upstash Redis REST token |
| `ADMIN_USERS` | Comma-separated usernames granted the admin section |
| `SEED_ADMIN_JSON` | Optional seeded admin account row (JSON: `name`, `salt`, `hash`, `pub`, `wrapped`, `created` — same shape a registration stores; `salt`/`hash` are the scrypt pair for the admin password). When unset, no account is seeded and the standalone admin entrance is disabled |
| `SITE_URL` | Public base URL of the site, used in emails |
| `BREVO_API_KEY` | Brevo API key (mail transport) |
| `RESEND_API_KEY` | Resend API key (alternative mail transport) |
| `MAIL_FROM` | Sender address for Brevo/Resend |
| `MAIL_WEBHOOK_URL` | Alternative mail transport: POSTs `{to, subject, text}` as JSON |
| `MAIL_DRY_RUN` | `1` = log emails instead of sending |
| `GLOBAL_CAP` | Max members across all rooms (default `2500`) |

Typical setup: register your admin account normally first (or generate
a seed row with the same scrypt scheme as `hashPass` in `server.js`),
put its username in `ADMIN_USERS`, and — if you want the standalone
entrance — its stored row in `SEED_ADMIN_JSON`.

## Tests

The `test-*.js` files are self-contained integration tests; most spawn
their own server instance on a scratch port:

```sh
node test-e2e.js
node test-accounts.js   # admin section needs TEST_ADMIN_PASS (+ TEST_ADMIN_USER, default "admin")
```

## License

MIT — see [LICENSE](LICENSE).
