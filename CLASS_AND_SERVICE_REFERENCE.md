# VulnScope Class and Service Reference

This document explains the responsibility of every backend class and the work performed by each service. It complements the architecture plan and `IMPLEMENTATION_TRACE.md`.

## Layer flow

```text
HTTP request -> controller -> service interface -> service implementation -> repository -> entity/database
```

Controllers translate HTTP requests into application calls. Services enforce business rules and authorization. Repositories persist and query entities. Entities represent durable state. DTOs define the API boundary and are not database entities.

## Application and web support

| Class | Package | Responsibility |
|---|---|---|
| `VulnScopeApplication` | root | Spring Boot entry point and application startup. |
| `SecurityConfig` | `config` | Builds the security filter chain, configures CSRF, session authentication, protected routes, and safe defaults. |
| `ApiException` | `web` | Runtime exception carrying an HTTP status and stable API error code. |
| `ApiExceptionHandler` | `web` | Converts validation and application failures into safe JSON responses without exposing stack traces or database details. |

## Identity package

### Entities

| Class | Responsibility |
|---|---|
| `UserAccount` | Stores user identity, password hash, display name, enabled state, and MFA state. Supports password changes and MFA enable/stage/disable operations. |
| `Organization` | Represents a tenant/organization. |
| `OrganizationMembership` | Connects a user to an organization with a `Role`. |
| `AuthSession` | Stores a hashed opaque session token, expiry, last-seen time, and revocation state. |
| `PasswordResetToken` | Stores a hashed, expiring, single-use password-reset token. |
| `AuditEvent` | Immutable audit record containing organization, actor, event type, IP address, metadata, and timestamp. |

### Supporting types

| Class | Responsibility |
|---|---|
| `Role` | Authorization enum: `OWNER`, `ADMIN`, `ANALYST`, `VIEWER`. |
| `AuthenticatedUser` | Immutable authenticated principal containing user ID, organization ID, and role. |
| `AuthDtos` | API records for registration, login, password reset, MFA, user, organization, and session responses. |
| `IdentitySecurityConfig` | Identity-specific Spring beans, including password hashing and authentication support. |
| `SessionAuthenticationFilter` | Reads the session cookie, resolves it through `AuthService`, and places `AuthenticatedUser` in Spring Security. |

### Repositories

| Repository | Work |
|---|---|
| `UserAccountRepository` | Finds users by normalized email. |
| `OrganizationRepository` | Persists and retrieves organizations. |
| `MembershipRepository` | Finds memberships by user, organization, or user/organization pair. |
| `AuthSessionRepository` | Finds sessions by token hash and queries expired sessions. |
| `PasswordResetTokenRepository` | Finds reset tokens by hash. |
| `AuditEventRepository` | Persists audit events. |

### `AuthService` and `AuthServiceImpl`

| Method | Work |
|---|---|
| `register` | Validates a new account, creates an organization and owner membership, stores a password hash, creates a session, and records the event. |
| `login` | Applies rate limiting, checks password/account state, validates MFA when enabled, creates a session, and records the result. |
| `logout` | Revokes the supplied session token when present. |
| `requestPasswordReset` | Creates a hashed, expiring reset token without revealing whether an email exists. |
| `confirmPasswordReset` | Validates and consumes a reset token, changes the password, and invalidates affected authentication state. |
| `beginMfa` | Generates and stages an MFA secret for the authenticated user. |
| `verifyMfa` | Verifies the code and enables MFA only after successful verification. |
| `lookup` | Resolves a raw session token into session, user, and membership data. |
| `lookupFromPrincipal` | Resolves the current authenticated principal into current identity data. |
| `organizationsFor` | Lists organizations available to the current user. |
| `organizationFor` | Returns one organization only when the current user belongs to it. |

### Other identity service and controllers

| Class | Work |
|---|---|
| `LoginRateLimiter` | Tracks failed login attempts, decides whether another attempt is allowed, records failures, and clears successful keys. |
| `AuthController` | `/api/v1/auth`: CSRF, registration, login, logout, current user, password reset, and MFA endpoints; owns the HTTP-only session cookie lifecycle. |
| `OrganizationController` | `/api/v1/organizations`: lists organizations available to the authenticated user. |

## Target package

### Entities, DTOs, and repositories

| Class | Responsibility |
|---|---|
| `Target` | Stores an organization-owned URL, normalized host/scheme/port, authorization expiry, verification status, and verification time. `isScannable` is the final safe-to-scan state check. |
| `TargetScope` | Stores an allowed or excluded path/scope entry belonging to a target. |
| `TargetStatus` | Lifecycle enum: `PENDING_VERIFICATION`, `VERIFIED`, `EXPIRED`, `DISABLED`. |
| `TargetDtos` | API records for target creation, hostname verification, target responses, and scope responses. |
| `TargetRepository` | Persists targets and lists them by organization in newest-first order. |
| `TargetScopeRepository` | Persists scopes and loads scopes for a target. |

### `TargetService` and `TargetServiceImpl`

| Method | Work |
|---|---|
| `create` | Normalizes the URL, rejects unsafe/private destinations, stores authorization expiry and scopes, and writes an audit event. |
| `list` | Returns only targets owned by the principal's organization. |
| `get` | Returns one target after tenant ownership checks and includes its scopes. |
| `verify` | Confirms the hostname, changes the target to verified, and records the action. |
| `disable` | Disables a target so it cannot be scanned and records the action. |
| `requireScannable` | Enforces ownership, expiry, verified state, and non-disabled state before a scan job can use the target. |

`TargetController` exposes `/api/v1/targets` for listing, creation, detail lookup, hostname verification, and disabling. It delegates business decisions to `TargetService`.

## Scan package

| Class | Responsibility |
|---|---|
| `ScanJob` | Durable scan request containing organization, target, requester, idempotency key, lifecycle status, and timestamps. |
| `ScanJobStatus` | Lifecycle enum: `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED`. |
| `ScanJobDtos` | API records for scan creation and scan-job responses. |
| `ScanJobRepository` | Persists jobs and finds existing jobs by organization/idempotency key. |
| `ScanExecution` | Stores one versioned test execution, progress, attempts, outcome, evidence, error, and timing. |
| `ScanExecutionStatus` | Execution lifecycle enum: `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED`. |
| `ScanExecutionRepository` | Lists executions belonging to a scan job. |

### `ScanJobService` and `ScanJobServiceImpl`

| Method | Work |
|---|---|
| `create` | Validates the idempotency key, checks target scannability, reuses a matching job when safe, or creates a queued job and audit event. |
| `list` | Lists jobs for the authenticated organization only. |
| `get` | Reads one job after tenant ownership validation. |
| `cancel` | Cancels a cancellable job and records the event. |

`ScanJobController` exposes `/api/v1/scan-jobs` for listing, detail lookup, creation with `Idempotency-Key`, and cancellation.

`ScanExecutionService` and `ScanExecutionServiceImpl` authorize execution reads, create execution records from selected test versions, enforce target and test prerequisites, dispatch the matching plugin, persist results/errors, and transition the parent job. `ScanExecutionController` exposes `/api/v1/scan-jobs/{id}/executions` for progress and results.

`ScanQueue` is the replaceable queue boundary. `InMemoryScanQueue` is the current testable worker adapter; it submits work to the bounded executor in `ScanExecutorConfig`. A RabbitMQ adapter can later implement the same interface without changing controllers or services.

Current limitation: this is the Phase 5 service boundary. Worker execution, RabbitMQ, execution records, retries, timeouts, and live progress are implemented in the current scan/discovery vertical slices; deployment-specific broker and worker provisioning remain operational concerns.

## Test registry package

| Class | Responsibility |
|---|---|
| `TestDefinition` | Immutable versioned security-test metadata: identity, category, target types, assessment mode, prerequisites, methodology, evidence, detection, verification, remediation, standards/risk references, safety profile, and enabled state. |
| `TestDefinitionDtos` | API records for registering and viewing test definitions. |
| `TestDefinitionRepository` | Finds definitions by test ID/version, lists definitions, and prevents duplicate versions. |
| `TestDefinitionService` | Application boundary for catalogue listing, detail lookup, registration, and execution eligibility checks. |
| `TestDefinitionServiceImpl` | Implements definition queries/registration, validates metadata at startup, and delegates execution safety checks. |
| `TestDefinitionValidator` | Rejects missing/invalid metadata and checks applicability to a target type. |
| `TestExecutionGuard` | Fail-closed guard for disabled definitions, wrong target type, unreachable targets, unapproved scope, and missing authenticated access. |
| `TestPrerequisiteContext` | Immutable facts supplied to the guard: reachability, authenticated access, and scope approval. |
| `SecurityTestPlugin` | Extension contract requiring a stable test ID and version for passive, active, or authenticated plugins. |
| `SecurityTestExecutionContext` | Immutable target information supplied to a plugin. |
| `SecurityTestExecutionResult` | Plugin outcome and evidence returned to the execution service. |
| `PassiveSecurityHeadersPlugin` | First real safe plugin: performs one bounded GET without following redirects and checks baseline security response headers. |
| `TestPluginRegistry` | Indexes discovered plugins by test ID/version and returns a matching plugin. |

`TestDefinitionController` exposes `/api/v1/test-definitions` for catalogue listing, versioned detail lookup, and owner/admin registration.

## Evidence package

| Class | Responsibility |
|---|---|
| `ScanEvidence` | Stores redacted evidence linked to one scan execution, including type, content, SHA-256 hash, and creation time. |
| `ScanEvidenceRepository` | Retrieves evidence for an execution in creation order. |
| `ScanEvidenceService` | Application boundary for recording and reading evidence. |
| `ScanEvidenceServiceImpl` | Redacts sensitive values, calculates SHA-256 hashes, persists plugin observations, and enforces tenant ownership on reads. |
| `ScanEvidenceController` | Exposes tenant-authorized evidence at `/api/v1/scan-executions/{executionId}/evidence`. |

## Dependency direction

```text
AuthController -> AuthService -> identity repositories -> identity entities
TargetController -> TargetService -> target repositories + audit repository
ScanJobController -> ScanJobService -> TargetService + scan repository + audit repository
TestDefinitionController -> TestDefinitionService -> registry repository + execution guard
```

The important boundaries are: controllers do not access repositories directly; services enforce tenant and role checks; scan creation must pass `TargetService.requireScannable`; test execution must pass `TestExecutionGuard`; DTOs cross HTTP boundaries while entities remain persistence/domain objects.

## Maintenance rule

When a class, service method, repository, controller, or package boundary changes, update this file and add a dated entry to `IMPLEMENTATION_TRACE.md`.
