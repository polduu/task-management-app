# Project Management App

Full-stack project management application (Trello/Jira style) built with Spring Boot and containerized for production. Designed to demonstrate enterprise backend patterns and DevOps practices.

---

## Tech Stack

### Backend
* **Java 17+ / Spring Boot**
* **Spring Data JPA (Hibernate) & PostgreSQL**
* **Spring Security & JWT** (Authentication & Authorization)
* **WebSockets** (Real-time updates)
* **Maven** (Dependency Management)

### Frontend
* React
* Nginx (Production static file server)

### DevOps & Infrastructure
* **Docker & Docker Compose** (Containerization)
* **GitHub Actions** (CI/CD pipelines for automated testing and builds)

---

## Project Structure

```text
project-management-app/
├── backend/          # Spring Boot REST API source code
├── frontend/         # Web user interface
├── compose.yml       # Multi-container orchestration
└── .github/          # CI/CD workflows
```

## Running locally

Copy `.env.example` to `.env` and replace the `change-me` values. Then create the key that signs
the access tokens (only once) and start everything:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out secrets/jwt-private.pem
chmod 600 secrets/jwt-private.pem
docker compose up --build
```

The API listens on `http://localhost:8080` (Swagger UI at `/swagger-ui.html`). If it does not
answer, check `docker compose logs backend`: without the signing key the backend keeps restarting
with `Cannot read the key file`.

## Access tokens

Access tokens are JWTs signed with RS256. Other services verify them with the public keys at
`GET /.well-known/jwks.json`, choosing the key by the `kid` header, and must also check `iss`, `aud`
and `exp`. They cannot tell that a session was closed, so a token stays valid for them until it
expires (15 minutes by default).

The key set can be cached for 5 minutes. A service that receives a `kid` it does not know must fetch
the set again before rejecting the token, with a limit on how often, or it will reject new tokens
right after a rotation.

| Variable | Default | Purpose |
|---|---|---|
| `JWT_PRIVATE_KEY_PATH` | none (set by Docker Compose) | RSA private key, PKCS#8 PEM, 2048 bits or more |
| `JWT_ISSUER` | `http://localhost:8080` | `iss` claim |
| `JWT_AUDIENCE` | `backend-api` | `aud` claim |
| `JWT_PREVIOUS_PUBLIC_KEY_PATH` | empty | Previous public key, still accepted while rotating |

Set your own issuer and audience in each deployment, and never share a key between them.

To rotate the key with Docker Compose:

```bash
openssl pkey -in secrets/jwt-private.pem -pubout -out secrets/jwt-previous-public.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out secrets/jwt-private.pem
```

Set `JWT_PREVIOUS_PUBLIC_KEY_PATH=/run/keys/jwt-previous-public.pem` in `.env` and recreate the
backend with `docker compose up -d --force-recreate backend`. Once the old tokens have expired,
empty the variable and run the same command again. `docker compose restart` does not read `.env`
changes.

**If the private key leaks, do not keep the old public key**, or tokens forged with it would still be
accepted. Generate a new key, leave `JWT_PREVIOUS_PUBLIC_KEY_PATH` empty, recreate the backend and
make the services that verify tokens drop their cached key set.

## Refresh tokens

A refresh token lasts 7 days without use (30 days at most per session), works once and is replaced by
a new one on every `POST /api/auth/refresh`. Using an old one again closes the whole session. How it
travels depends on the client, which says so with the `X-Client-Type` header when it signs in
(`login`, `verify-email`, `google` and `github`):

| Client | Header | Sign in | `refresh` and `logout` |
|---|---|---|---|
| Web | none | Cookie `refresh_token`, not in the body | The browser sends the cookie; no body |
| Mobile | `X-Client-Type: mobile` | `refreshToken` in the body, no cookie | Send `{"refreshToken": "..."}` in the body |

The cookie is `HttpOnly`, `SameSite=Strict`, `Path=/api/auth` and `Secure`, so scripts on the page
cannot read it and it is only sent to the auth endpoints. A token that arrives in a cookie always
gets its replacement in a cookie, whatever header the request carries. `logout`, `logout-all` and
`delete-account` clear the cookie.

The frontend and the API must share a domain (the dev server and Nginx proxy `/api` for this).
`Secure` makes browsers drop the cookie over plain HTTP outside `localhost`, so set
`REFRESH_COOKIE_SECURE=false` only for local HTTP setups, never in production. Swagger UI does not
send the cookie: to try `refresh` there, use the body.

## Email verification

Registering does not create the account right away:

1. `POST /api/auth/register` stores a pending registration and sends an email (`202`).
2. The email links to `FRONTEND_URL/#token=...`. The link expires in 24 hours.
3. `POST /api/auth/verify-email` with the token and the password creates the account and signs in (`201`).

The frontend screen for the link is not built yet, so call the endpoint from Swagger with the
token from the email.

Locally, [Mailpit](https://mailpit.axllent.org) catches every email and nothing is really sent:
read them at `http://localhost:8025`.

| Variable | Default in Docker Compose | Purpose |
|---|---|---|
| `MAIL_HOST` | `mailpit` | SMTP server |
| `MAIL_PORT` | `1025` | SMTP port |
| `MAIL_USERNAME` | empty | SMTP user |
| `MAIL_PASSWORD` | empty | SMTP password |
| `MAIL_SMTP_AUTH` | `false` | Set to `true` for a real provider |
| `MAIL_SMTP_STARTTLS` | `false` | Set to `true` to require an encrypted connection |
| `MAIL_FROM` | `no.reply@localhost` | Sender address |
| `FRONTEND_URL` | `http://localhost:3000` | Base URL of the link in the email |

Do not deploy with Mailpit: set these variables to a real SMTP provider.

When the backend runs outside Docker, `MAIL_HOST` defaults to `localhost`.

## Password reset

1. `POST /api/auth/forgot-password` with the email always answers `202`, whether the account exists
   or not. If it exists, it receives a link. Each address can ask 3 times per hour.
2. The email links to `FRONTEND_URL/#reset-password?token=...`. The link expires in 1 hour.
3. `POST /api/auth/reset-password` with the token and `newPassword` changes the password (`204`),
   signs out every session, disables the other reset links and emails a confirmation.

Accounts created with Google or GitHub can use it to set their first password. As with email
verification, there is no frontend screen yet, and the same mail settings apply.

## Account management

These endpoints need an access token and only act on the account it belongs to.

| Endpoint | Body | Effect |
|---|---|---|
| `POST /api/auth/change-password` | `currentPassword`, `newPassword` | Changes the password, signs out the other sessions and disables pending reset links |
| `POST /api/auth/delete-account` | `password` | Permanently deletes the account, its sessions and linked providers |
| `POST /api/auth/{google,github}/link` | provider credential, `password` | Adds a sign-in method |
| `POST /api/auth/{google,github}/unlink` | `password` | Removes a sign-in method, never the only one |

All of them answer `204`. Each one asks for the account password. Accounts without one (created with
Google or GitHub) leave it out and must have signed in during the last 5 minutes; for them
`change-password` sets the first password. A failed check answers `403`. Attempts are rate limited
per user.

Each change sends a notice to the account's email. Deleting an account cannot be undone.

## Backend development

Outside Docker, `./mvnw spring-boot:run` needs `JWT_PRIVATE_KEY_PATH=../secrets/jwt-private.pem`.

Run backend tests from the `backend` directory:

```bash
./mvnw clean test
```

When using VS Code, disable the Java extension's automatic build before running
Maven. Otherwise, its Eclipse compiler can overwrite Maven's generated
MapStruct classes in `backend/target`, causing `UserMapper` compilation or
Spring bean errors.

In `.vscode/settings.json`:

{
  "java.autobuild.enabled": false
}
