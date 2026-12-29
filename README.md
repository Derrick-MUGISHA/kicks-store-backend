# Kicks Backend Server

The Kicks store backend runs on NestJS, TypeScript and PostgreSQL. Its
[database schema](db/schema.sql) covers the product catalog, user accounts,
linked identities, login sessions and one-time passwords (OTPs).

The only HTTP route currently available is `GET /`. It returns `Hello World!`.
Product and authentication endpoints are still in development.

## Database design

| Table | Purpose |
| --- | --- |
| `products` | Stores names, descriptions, prices and stock counts. |
| `users` | Stores a unique lowercase email, optional password hash, verification time, time zone and location. |
| `auth_identities` | Links a user to one account per provider. Each GitHub or Microsoft account can belong to only one user. |
| `auth_sessions` | Records the refresh token hash, sign-in method, device, IP address, location, last activity, expiry and revocation time. |
| `otp_challenges` | Tracks email verification and sign-in codes, including their hashes, expiry, attempts and final status. |

Deleting a user also deletes their linked identities, sessions and OTP
challenges. Store only hashes of passwords, refresh tokens and OTPs.

Each user can have one pending challenge per purpose. An expired challenge
still occupies that slot until it is consumed or invalidated. Invalidate
an expired challenge before issuing a replacement.

## Local development

Use Node.js 24, pnpm 12 and PostgreSQL 14 or later.

```sh
pnpm install --frozen-lockfile
cp -n .env.example .env
```

Keep your existing `.env` if you already have one.

### Configure PostgreSQL

Start your local PostgreSQL server. The example configuration uses
`127.0.0.1:5433`. If your server uses the default port, change the port to
`5432` in both the connection URL and the commands below.

For a new database, connect with a PostgreSQL administrator account and run
these commands in `psql`. Skip this step if the role and database already exist.

```sql
CREATE ROLE kicks LOGIN;
\password kicks
CREATE DATABASE kicks_store OWNER kicks;
```

Set `DATABASE_URL` in `.env` to match your local role and database. Replace
`change_me` with the URL-encoded password.

```dotenv
DATABASE_URL=postgresql://kicks:change_me@127.0.0.1:5433/kicks_store
PORT=3000
```

Apply the schema and inspect the tables.

```sh
pnpm db:init
psql -h 127.0.0.1 -p 5433 -U kicks -d kicks_store -c '\dt'
```

The setup command accepts only local URLs without query parameters. It creates
the product and authentication tables if absent and refreshes the triggers that
maintain `updated_at`. Running it again preserves existing rows. Changes to
existing columns require a separate migration.

### Run the server

```sh
pnpm start:dev
```

In a second terminal, run `curl http://127.0.0.1:3000/` to check the HTTP
server. This route does not query PostgreSQL.

## Development commands

| Command | Purpose |
| --- | --- |
| `pnpm lint` | Check source and test files |
| `pnpm test` | Run unit tests |
| `pnpm test:e2e` | Run HTTP integration tests |
| `pnpm build` | Compile the application into `dist/` |
| `pnpm start:prod` | Run the compiled server |
