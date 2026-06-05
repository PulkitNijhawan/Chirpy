# Chirpy

A small social API written in Go. Chirpy models the backend of a Twitter-like app with users, short posts, authentication, refresh tokens, and webhook-driven account upgrades.

## Highlights

- HTTP API built with Go's standard `net/http` router
- PostgreSQL persistence with SQL migrations and sqlc-generated query code
- Password hashing, JWT auth, refresh-token issuance, and token revocation
- Chirp creation, listing, lookup, deletion, sorting, and profanity cleanup
- Polka webhook endpoint secured with API-key auth for user upgrades
- Admin endpoints for health, traffic metrics, and development resets

## Tech Stack

- Go
- PostgreSQL
- sqlc
- JWT
- Argon2id password hashing

## Running Locally

Create a `.env` file with:

```sh
DB_URL=postgres://user:password@localhost:5432/chirpy?sslmode=disable
PLATFORM=dev
SERVER_JWT_SECRET=replace-me
POLKA_KEY=replace-me
```

Then run:

```sh
go mod download
go run .
```

The API listens on `http://localhost:8080`.

## Useful Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/healthz` | Health check |
| `POST` | `/api/users` | Create a user |
| `POST` | `/api/login` | Login and receive access and refresh tokens |
| `PUT` | `/api/users` | Update the authenticated user |
| `POST` | `/api/chirps` | Create an authenticated chirp |
| `GET` | `/api/chirps` | List chirps |
| `GET` | `/api/chirps/{chirpID}` | Fetch one chirp |
| `DELETE` | `/api/chirps/{chirpID}` | Delete your chirp |
| `POST` | `/api/refresh` | Issue a new access token |
| `POST` | `/api/revoke` | Revoke a refresh token |
| `POST` | `/api/polka/webhooks` | Handle upgrade webhooks |

## Tests

```sh
go test ./...
```
