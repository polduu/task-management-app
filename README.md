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

Copy `.env.example` to `.env`, replace the `change-me` values and start everything:

```bash
docker compose up --build
```

The API listens on `http://localhost:8080` (Swagger UI at `/swagger-ui.html`).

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
