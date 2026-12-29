# Kicks Backend Server

Kicks Backend Server powers customer accounts for the Kicks online store.
Customers can verify their email, sign in, recover access and manage active
sessions. When a password sign-in comes from an unfamiliar browser or network,
the server asks the customer to confirm it by email.

The API is built with NestJS and TypeScript and uses PostgreSQL for account,
session and product data.

[Authentication guide](docs/authentication.md) · [Browser integration](examples/browser-auth.mjs) · [Local Swagger UI](http://127.0.0.1:3000/docs)
