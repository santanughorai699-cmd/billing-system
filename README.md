# Kalyani Embroidery Bill Management System

An Express + Turso (libSQL) backend that serves a single-page React app (`index.html`).

## Requirements

- Node.js 20.6 or newer (18+ works, but `--env-file` needs 20.6+)
- A Turso database and its auth token
- An email provider for forgot-password OTP (Resend or Gmail app password)

No new npm packages are needed beyond `express` and `@libsql/client`. `security.js` uses Node's built-in `crypto`.

## Files

| File | Purpose |
| --- | --- |
| `server.js` | API, authentication, authorization, validation |
| `security.js` | Password hashing, TOTP 2FA, OTP hashing, secret encryption, lockout logic |
| `index.html` | Frontend. Contains no secrets. |
| `.env.example` | Environment variable template |
| `test/security.test.js` | Unit tests for the security helpers |

## Setup

```bash
npm install
cp .env.example .env        # then fill in the values (server only)
node --env-file=.env server.js
```

Open http://localhost:8000.

On first start, if the `users` table is empty, one admin is created from `INITIAL_ADMIN_ID` and `INITIAL_ADMIN_PASSWORD`. If the password is not set, a random one is printed once to the console. Admins then add employees from **Manage Users**.

## Secrets

- The database URL, database token, `APP_SECRET`, and email keys are read only from environment variables.
- Nothing secret is in `index.html` or sent to the browser.
- The server exits at startup if `APP_SECRET` (32+ characters) or the Turso credentials are missing. It never falls back to a local file in production.
- Deleting an account never re-creates a default account. The seed step runs only on an empty database.

**If any of these were ever committed, pasted in chat, or placed in frontend code, rotate them now:** the Turso auth token, the email API key, and every account password that was ever a default (`s1`, `b1`, `b2`, `s3`, or any value in an older README).

## Authentication

**Employees** sign in with User ID and password.

**Admins** sign in with User ID and password, then a 6-digit code from an authenticator app (TOTP, RFC 6238). The first admin sign-in shows a setup key. The admin adds it to Google Authenticator or Microsoft Authenticator, then enters the code. Password-only sign-in never returns a session for an admin.

- Codes are single-use. A code cannot be replayed in the same 30-second window or after it has been used.
- The TOTP secret is stored encrypted (AES-256-GCM) with `APP_SECRET`.
- An admin cannot reset their own 2FA. Another admin can reset it from **Manage Users → Reset 2FA**. The reset also signs that user out.
- There are no recovery codes. If the only admin loses their device, reset 2FA through the database or add a second admin first.

## Rate limits and lockout

| Action | Limit | Lock |
| --- | --- | --- |
| Wrong password for an account | 5 failures in 15 minutes | **Locked 10 minutes** |
| Failures from one IP address | 100 in 15 minutes | Locked 15 minutes |
| Wrong 2FA code | 5 in 10 minutes | Locked 10 minutes |
| Forgot-password OTP sent | 5 per hour per account, 60 s between sends | Silently skipped |
| Forgot-password OTP sent | 30 per hour per IP | Locked 1 hour |
| Wrong OTP entered | 5 per OTP, then the OTP is void; 5 per 15 minutes per account | Locked 15 minutes |

The per-IP limit is generous because shop staff often share one internet connection.

Lockouts are stored in the database, so they survive a restart. A successful email-OTP password reset clears the lock on that account.

## Forgot password

- The response is the same whether or not the User ID exists, so the page cannot be used to find accounts.
- The OTP is 6 digits, stored as an HMAC (not plaintext), expires after 10 minutes, and works once.
- A password reset signs out every session for that account.
- A password reset does **not** skip 2FA. Admins still need their authenticator code after resetting a password.
- The OTP is kept out of the email subject line.

## Passwords

- New passwords must be 8 to 128 characters. This applies to employee creation, admin resets, and forgot-password.
- Passwords are stored with scrypt and a random salt.
- Plaintext passwords from older versions are hashed in place at startup. The same password keeps working.

## Security headers and session replay

The server sends a Content-Security-Policy that allows scripts only from the app itself and the two CDNs the page uses. It also sets `connect-src 'self'`, so the browser cannot send page data, including any session-replay recording, to a third-party server. Frame embedding is denied, and the referrer is hidden.

If a session-replay tool is installed in the hosting dashboard, or added through a browser extension or proxy, remove it there. The CSP blocks it from sending recordings out. Sensitive inputs also carry common masking attributes (`data-private`, `data-clarity-mask`, `data-hj-suppress`, `data-rr-mask`) for tools that honour them.

## Lists, idempotency and backups

- **Paging:** `GET /api/bills?limit=50&offset=0&q=&stage=&item=&worker=` returns one page (default 50, max 200). The total is in the `X-Total-Count` header. `stage` is one of `received`, `in_progress`, `completed`, `due`.
- **Totals:** `GET /api/bills/summary` returns tab counts and the count, amount and pending sum for the current filters. `GET /api/bills/delivery-alerts?today=YYYY-MM-DD` returns only the reminders that are due.
- **Idempotency:** `POST /api/bills` and `POST /api/bills/:id/record-payment` accept an `Idempotency-Key` header (8 to 128 letters, digits, `_` or `-`). A repeat with the same key from the same user returns the first successful response and does not run the action again. Failed attempts are not remembered, so they can be retried. Keys expire after 24 hours.
- **Payments:** a payment is applied only if the bill's advance amount has not changed since it was read, so two payments racing each other cannot overpay.
- **Backups:** `node scripts/backup.js [outDir]` writes the `users`, `bills` and `work_activity` tables to one JSON file and reads it back to check it. Set `BACKUP_ENCRYPTION_KEY` (at least 16 characters) to encrypt it with AES-256-GCM. The file holds password hashes and phone numbers, so keep the key out of the repository. `.github/workflows/backup.yml` runs this every day at 06:00 IST. It needs the repository secrets `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN` and `BACKUP_ENCRYPTION_KEY`, and keeps the artifact for 30 days.

## Testing

```bash
node --test test/security.test.js
```

The API test starts the real server on a temporary database and checks login, cookies, idempotency, payments, paging, and delivery alerts:

```bash
node test/api.test.js
```

The tests cover the RFC 6238 TOTP vectors, replay protection, the lockout state machine, password hashing (new and legacy formats), secret encryption, and OTP hashing.

## Production checklist

1. Set `NODE_ENV=production` and serve over HTTPS. The server sends HSTS in production.
2. Set `APP_SECRET`, `TURSO_*`, and an email provider. Do not set `DEV_LOCAL_DB`.
3. Rotate the Turso token and any email key that was ever exposed.
4. Sign in as the initial admin, change the password, and set up 2FA immediately.
5. Remove any old default accounts you no longer need.
6. If the app sits behind a reverse proxy, set `TRUST_PROXY=1`.
7. Back up the Turso database regularly.

## Known limits

- The page compiles JSX in the browser with Babel and loads React from unpkg. That is slow and needs `'unsafe-eval'` in the CSP. For production, precompile the page and serve the bundle from your own domain.
- The session is an HttpOnly cookie (`bbs_session`, SameSite=Lax), so page scripts cannot read it. A script injected into the page could still act for the user while the page is open, so keeping third-party scripts out (see above) remains the main defence.
- The per-account lockout can be used by an attacker to lock a specific employee out for 10 minutes. That is the trade-off for brute-force protection. An admin can reset the password to clear it.
