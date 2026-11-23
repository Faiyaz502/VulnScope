# VulnScope Backend

VulnScope is a security-focused Spring Boot backend for managing authenticated users, organizations, authorized scan targets, and target scope.

## Features

- User registration and login
- Secure, database-backed session cookies
- CSRF protection
- Password hashing with BCrypt
- Password reset token workflow
- Optional MFA enrollment and verification using TOTP-compatible codes
- Organization membership and tenant-isolated resources
- Target authorization with explicit hostname verification
- Allow/exclude path scope definitions
- Protection against private, loopback, link-local, and other restricted target addresses
- Audit events for important identity and target actions
- PostgreSQL database migrations managed by Flyway
- Health and info endpoints through Spring Boot Actuator

## Technology stack

- Java 21
- Spring Boot 3.3.5
- Spring Web
- Spring Security
- Spring Data JPA / Hibernate
- PostgreSQL
- Flyway
- Maven
- JUnit and MockMvc

## Requirements

- Java 21 or newer
- PostgreSQL 14 or newer
- Maven 3.9.x, or the included Maven Wrapper

## Configuration

The application reads configuration from environment variables. Defaults are shown below.

| Variable | Default | Description |
| --- | --- | --- |
| `DB_URL` | `jdbc:postgresql://localhost:5432/vulnscope` | PostgreSQL JDBC URL |
| `DB_USERNAME` | `vulnscope` | Database username |
| `DB_PASSWORD` | — | Database password |
| `SERVER_PORT` | `8080` | HTTP port |
| `COOKIE_SECURE` | `false` | Set to `true` when serving over HTTPS |

Create a PostgreSQL database and user, for example:

```sql
CREATE USER vulnscope WITH PASSWORD 'change-me';
CREATE DATABASE vulnscope OWNER vulnscope;
```

For production, use a strong secret, TLS, restricted database permissions, and `COOKIE_SECURE=true`.

## Running locally

Set the database password, then start the application:

### Windows PowerShell

```powershell
$env:DB_PASSWORD = "change-me"
.\mvnw.cmd spring-boot:run
```

### Linux or macOS

```bash
export DB_PASSWORD=change-me
./mvnw spring-boot:run
```

The API starts at `http://localhost:8080`. Flyway applies the migrations in `src/main/resources/db/migration` automatically.

## API overview

All API routes are under `/api/v1`.

| Method | Endpoint | Authentication |
| --- | --- | --- |
| `GET` | `/api/v1/auth/csrf` | Public |
| `POST` | `/api/v1/auth/register` | Public |
| `POST` | `/api/v1/auth/login` | Public |
| `POST` | `/api/v1/auth/logout` | Authenticated |
| `GET` | `/api/v1/auth/me` | Authenticated |
| `POST` | `/api/v1/auth/password-reset/request` | Public |
| `POST` | `/api/v1/auth/password-reset/confirm` | Public |
| `POST` | `/api/v1/auth/mfa/enroll` | Authenticated |
| `POST` | `/api/v1/auth/mfa/verify` | Authenticated |
| `GET` | `/api/v1/organizations` | Authenticated |
| `GET` | `/api/v1/organizations/{organizationId}` | Authenticated and organization member |
| `GET` | `/api/v1/targets` | Authenticated |
| `POST` | `/api/v1/targets` | Authenticated |
| `POST` | `/api/v1/targets/{id}/verify` | Authenticated and target owner |
| `GET` | `/actuator/health` | Public |

### Registration example

```bash
curl -i -c cookies.txt \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"a-strong-password-123","displayName":"Example User"}' \
  http://localhost:8080/api/v1/auth/register
```

State-changing requests require the CSRF token returned by `/api/v1/auth/csrf`. The session is stored in the `vulnscope_session` HttpOnly cookie.

### Create a target

Targets begin in `PENDING_VERIFICATION` state. A target must be explicitly verified by submitting its hostname before it can be used by future scanning features.

```json
{
  "baseUrl": "https://example.com",
  "authorizationExpiresAt": "2030-01-01T00:00:00Z",
  "allowedPaths": ["/public"],
  "excludedPaths": ["/admin"]
}
```

Only public HTTP and HTTPS targets are accepted. Credentials, query strings, fragments, and restricted/private addresses are rejected.

## Testing

Tests use an in-memory H2 database with PostgreSQL compatibility mode:

```bash
./mvnw test
./mvnw verify
```

On Windows:

```powershell
.\mvnw.cmd test
.\mvnw.cmd verify
```

`verify` also checks the configured JaCoCo thresholds:

- At least 80% line coverage
- At least 55% branch coverage

## Project layout

```text
src/main/java/com/example/VulnScope/
├── config/       Spring Security configuration
├── identity/     Users, sessions, organizations, MFA, recovery, auditing
├── target/       Authorized targets and path scopes
└── web/          API exception handling

src/main/resources/
├── application.yml
└── db/migration/ Flyway database migrations
```

## Security notes

- Raw session and password-reset tokens are not persisted; hashes are stored instead.
- Sessions expire after eight hours and are revoked on logout and password reset.
- Login attempts are rate limited by client IP.
- Organization and target access is checked server-side.
- Target verification requires an explicit hostname confirmation.
- Do not expose database credentials or production secrets in source control.

## License

No license has been specified yet.
