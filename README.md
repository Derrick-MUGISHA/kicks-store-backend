# Kick’s shoe archive API

NestJS and PostgreSQL serve the footwear catalog, translated previews, verified reader accounts, saved stories and editorial tools. A guest can browse the archive. Signing in unlocks the complete text of each history.

- [Setup and authentication](docs/authentication.md)
- [Archive API, event definitions and publishing workflow](docs/archive.md)
- [Local Swagger UI](http://127.0.0.1:3000/docs) and [OpenAPI JSON](http://127.0.0.1:3000/docs-json)
- [Bearer client example](examples/browser-auth.mjs)

Run `pnpm db:init` against a local PostgreSQL database before starting the service. It creates the schema and inserts missing starter stories without overwriting edits. For a hosted deployment, apply the reviewed schema and seed with a database migration tool. Do not expose database credentials or signing keys to Vue.

Run `pnpm lint`, `pnpm build` and `pnpm test`. Set `AUTH_TEST_DATABASE_URL` to a dedicated local PostgreSQL URL and run `pnpm test:e2e`. Database tests skip without this variable. CI supplies an isolated PostgreSQL service.
