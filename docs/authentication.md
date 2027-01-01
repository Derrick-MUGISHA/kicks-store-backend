# Authentication guide

Use [Swagger UI](http://127.0.0.1:3000/docs) for request and response examples
or [download the OpenAPI document](http://127.0.0.1:3000/docs-json).
All paths below are relative to `/auth`.

## Reader accounts

The Vue app uses same-origin requests. Vite proxies `/auth/` to
`http://127.0.0.1:3000`. In production, forward the same path unchanged to
Nest, use HTTPS and set `NODE_ENV=production`. Keep credentialed cross-origin
access disabled. The separate commerce service setting has no effect on login.

1. POST `/register` with email, optional password, name, optional phone and
   `privacyAccepted: true` when supplying profile fields. The server assigns
   the customer role. POST `/otp/verify` with email and code.
2. Send `X-Kicks-Client: web` on browser routes and a consistent `X-Timezone`
   throughout. POST `/browser/login` with email and password. For a 202
   challenge, POST `/browser/verify` with email and code. Passwordless users
   request a code from `/login/otp/request` before that same verification step.
3. Success returns a user with id, name and role. The browser stores both
   tokens in HttpOnly cookies. POST `/browser/session` with an empty object
   to restore the user or rotate expired access credentials. Serialize calls
   across tabs. POST `/browser/logout` revokes this session and clears cookies.
4. Guests receive published previews from the catalog API. GET `/browser/history/:id/:language` returns
   the full history only with a valid session. The language is en, fr or rw.
   See the [archive guide](archive.md) for editing, bookmarks and view counts.

## Try a request in Swagger UI

Open **POST /auth/register**, select **Try it out**, and replace the sample
email with an address you control. For passwordless registration, send only
the email field.

```json
{
  "email": "customer@example.com"
}
```

The server reads `User-Agent` from the incoming request. Browsers supply it
automatically. If it is absent, the browser and operating system are recorded
as `Unknown`. You can omit the optional `X-Timezone` header.

Examples show the expected format. Use the code from your email, the tokens
returned by sign-in and the session ID from `GET /auth/sessions`. OAuth
callbacks receive their parameters from the provider during a browser redirect.

## Choose a sign-in flow

| Goal | Requests |
| --- | --- |
| Create an account | POST `/register` with `email` and an optional `password`, then POST `/otp/verify` with `email` and `code`. Verification only confirms the address. |
| Replace a verification code | POST `/otp/resend` with `email`. Wait 60 seconds after issuance. Register again if the 24-hour verification window has closed. |
| Use a password | POST `/login` with `email` and `password` after verification. |
| Use email alone for a passwordless account | POST `/login/otp/request` with `email`, then POST `/login/otp/verify` with `email` and `code`. |
| Recover access | POST `/password/forgot` with `email`, then POST `/password/reset` with `email`, `code` and `newPassword`. Sign in again. |
| Change a password | POST `/password/change` with a bearer token, `currentPassword` and `newPassword`. Sign in again. |

Send JSON. Keep six-digit codes as strings to preserve leading zeros. Each code
is valid for one purpose and expires after ten minutes or five incorrect attempts.
A replacement invalidates its predecessor. A 202 response to a login or recovery
request does not confirm delivery. Wait at least 60 seconds before retrying.
Passwords must be 8–128 characters. Registration accepts an IANA `timezone`
or an `X-Timezone` header and defaults to UTC.

## Password sign-in and device verification

1. POST `/otp/verify` with the registration code. The response is
   `{"message":"Email verified successfully."}`. No session is created.
   The browser receives a 30-day HttpOnly `kicks_device` cookie.
2. POST `/login` with `email` and `password`. A trusted browser receives HTTP
   200 with only `accessToken` and `refreshToken`. An incorrect password returns 401.
3. HTTP 202 with `otpRequired: true` means the browser or network needs
   verification. POST `/login/otp/verify` with `email` and the new six-digit
   `code` in the same browser. This creates a session and remembers the device.
   Password accounts must start with `/login`. Repeat that step for a new code.
4. Use the same host and cookie jar throughout. Avoid switching between
   `127.0.0.1` and `localhost`. Send the same `X-Timezone` on confirmation,
   login, OTP verification and refresh. It defaults to UTC.

The server checks a random device cookie, browser, operating system, source IP
and reported time zone. These signals approximate location. A new address, VPN,
browser update or cleared cookies can prompt verification. Two locations sharing
the same network and time zone may be indistinguishable. A password change,
reset or logout from all sessions clears trusted devices.

## JWTs and frontend integration

The API signs both JWTs with ES256. Sign in again after upgrading. Standard
claims including user and session IDs and expiry are readable. The refresh JWT
contains no profile.

Use the [browser example](../examples/browser-auth.mjs) with `jose` version 6
and a same-origin frontend. It creates a non-exportable browser private key and
sends the public P-256 JWK as base64url JSON in `X-Profile-Key`. The API includes
the profile as an encrypted JWE in the access JWT when the header is present.
Without it, the API omits the profile. After OAuth sign-in, refresh with the
public key to request an encrypted profile.

```js
const client = await createAuthClient();
let result = await client.login(email, password);
if (result.otpRequired) {
  const code = await askForCode(); // Your six-digit code input
  result = await client.verifyLogin(email, code);
}
const { accessToken, refreshToken } = result;
const { id, email: accountEmail, timezone } = await client.readProfile(accessToken);
```

The example verifies the access JWT against GET `/jwks` before decrypting.
Keep the same client instance for the lifetime of the page. After a reload,
a new key can receive the profile on refresh. Keep server secrets out of the
frontend and do not log codes, tokens or private keys.

Send `Authorization: Bearer <accessToken>` to GET `/me` or GET `/sessions`.
Use POST `/refresh` once with the current `refreshToken` and replace both tokens.
For all providers, a refresh from an untrusted location or device returns 401.
Reusing a revoked refresh JWT revokes active sessions. Serialize refresh calls.
Use DELETE `/sessions/{id}`, POST `/logout` or POST `/logout/all` to sign out.

## Browser sign-in

Open GET `/google`, `/github` or `/microsoft` in a browser. Keep the same browser
and host through the redirect to `/auth/{provider}/callback`. The callback needs
the original state cookie and returns JSON. Start again if the ten-minute state
window expires. Use one provider flow at a time because they share a cookie.

The service matches returning customers by provider and provider account ID.
It rejects an email collision with HTTP 409. Use the original sign-in method.
Existing links to a different registration provider require review and cannot
be used to sign in. Microsoft must return a subject, email and explicit
`email_verified: true`. If verification is unavailable, use email sign-in
or register by email. A username does not establish email ownership.

## Request limits and recovery

Registration, verification resend, login code requests and recovery requests
return HTTP 202 for valid input regardless of account eligibility. Requests wait for any SMTP attempt before responding. SMTP latency can make eligible requests slower, even with identical response bodies. HTTP 202 does not guarantee delivery.
If no email arrives, request a new code after the cooldown.
Changing or resetting a password cancels all pending codes and sessions.

Each authentication endpoint allows 30 POST requests per IP per minute (120 for product views),
or 120 requests for other methods. POST requests with an email also have a
limit of 10 per normalized email per endpoint per minute. On HTTP 429,
wait for the number of seconds in `Retry-After`. PostgreSQL shares counters
across instances. Run the schema update before deploying the guard.
Behind a proxy, set TRUSTED_PROXY_IPS to a comma-separated list of trusted proxy IP addresses or requests
may share the proxy's IP limit. Swagger clears authorization on reload.

## Requirements and setup

Use Node.js 24.7 or later, pnpm 10.34.9 and PostgreSQL 14 or later.

```sh
pnpm install --frozen-lockfile
cp -n .env.example .env
node scripts/init-signing-key.mjs
```

Point `DATABASE_URL` at a local database owned by the application role.
The example uses `127.0.0.1:5433`. Keep any existing local credentials.
After configuring the secrets and mail settings below, run `pnpm db:init`,
then `pnpm start:dev`. The initialization script accepts only loopback URLs
without query parameters. Back up older databases first. The current schema
preserves existing city and country columns and adds reader profile fields.

Running the server requires `DATABASE_URL`, `JWT_SECRET`, `OTP_HASH_SECRET`
and the email settings described below. The database setup command creates
the product, user, identity, session and OTP tables. It also initializes shared request limits.

## Email, OTP and token configuration

Registration and OTP sign-in send six-digit codes through Gmail SMTP. In your
Google Account, enable 2-Step Verification, create an App Password and add
these values to `.env`:

```dotenv
JWT_SECRET=
ACCESS_TOKEN_TTL_SECONDS=900
REFRESH_TOKEN_TTL_SECONDS=2592000
OTP_HASH_SECRET=
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=your-account@gmail.com
SMTP_PASS=your-16-character-gmail-app-password
MAIL_FROM="Kicks Store <your-account@gmail.com>"
```

Run `openssl rand -hex 32` twice. Use distinct values for `JWT_SECRET`
(device proofs and OAuth state) and `OTP_HASH_SECRET` (OTP and rate-limit
hashes). The signing-key script creates a separate `JWT_SIGNING_KEY` in
the ignored local `.env`. Share the same private signing key across backend
instances through your secret manager. Changing the key invalidates tokens.

`SMTP_HOST`, `SMTP_PORT` and
`SMTP_SECURE` default to Gmail's secure SMTP endpoint. `MAIL_FROM` defaults to
`Kicks Store <SMTP_USER>`. Never commit `.env` or a Gmail App Password.

### OAuth providers

Configure only the providers you use. Each provider requires its own credentials.

```dotenv
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://127.0.0.1:3000/auth/google/callback

MICROSOFT_CLIENT_ID=
MICROSOFT_CLIENT_SECRET=
MICROSOFT_TENANT_ID=common
MICROSOFT_REDIRECT_URI=http://127.0.0.1:3000/auth/microsoft/callback

GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
GITHUB_REDIRECT_URI=http://127.0.0.1:3000/auth/github/callback
```

Register the redirect URIs in each provider console. Google uses OpenID
Connect, Microsoft uses OpenID Connect and Microsoft Graph, and GitHub reads
the account's verified email addresses. OAuth cookies are marked `Secure`
when `NODE_ENV=production`, so use HTTPS in production.

## Run the regression tests

Run `pnpm test` for unit tests. To include the PostgreSQL authentication tests,
set `AUTH_TEST_DATABASE_URL` to a local test database URL without query parameters
and run `pnpm test:e2e`. The test role needs permission to create a temporary
schema. Tests use simulated email and provider responses and drop the schema
on completion. Without that variable, the database suite is skipped.
