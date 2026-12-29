# Kicks Backend Server

Kicks is a NestJS and TypeScript backend for the Kicks store. It uses PostgreSQL
to store product names, descriptions, prices and stock levels. The server
currently exposes a single route, `GET /`, which returns `Hello World!`.
Product endpoints are still to come.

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

Apply the schema and inspect the table.

```sh
pnpm db:init
psql -h 127.0.0.1 -p 5433 -U kicks -d kicks_store -c '\d products'
```

The setup command accepts only local URLs without query parameters. It creates
the products table if absent and refreshes the trigger that maintains
`updated_at`. Running it again preserves existing rows. Changes to existing
columns require a separate migration.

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
