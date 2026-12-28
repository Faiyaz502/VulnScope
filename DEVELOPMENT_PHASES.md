# Development Phases

This document tracks VulnScope backend development phase by phase. A phase is complete only when its implementation, security checks, tests, and documentation are in place.

> The authoritative phase order and acceptance criteria are maintained in the parent-level `VULNSCOPE_IMPLEMENTATION_CHECKLIST.md` and `VulnScope_Complete_Architecture_and_Implementation_Plan.md`. This local summary is retained for orientation; the newer trace records the implemented Phase 5 execution vertical slice and Phase 6 evidence foundation.

## Phase 1 — Application foundation

Status: **Complete**

- Spring Boot application structure
- Java 21 and Maven build
- PostgreSQL configuration
- Flyway migrations
- H2-based test profile
- Health and information endpoints

## Phase 2 — Identity and security

Status: **Complete**

- User registration and login
- BCrypt password hashing
- Database-backed session cookies
- CSRF protection
- Logout and session expiration
- Password reset token workflow
- MFA enrollment and verification
- Login rate limiting
- Organization membership isolation
- Security and authentication integration tests

## Phase 3 — Target authorization and scope

Status: **Complete**

- Authorized target creation
- Public HTTP/HTTPS URL validation
- Private and restricted address rejection
- Allow-path and exclude-path scope storage
- Explicit hostname confirmation
- Organization-scoped target access
- Target detail retrieval
- Integration tests for cross-tenant access denial

## Phase 4 — Target lifecycle and auditability

Status: **Complete**

- Target verification state
- Authorization expiry state
- Explicit target disabling without deleting history
- Audit events for target creation, verification, and disabling
- Scope preservation after disabling

## Phase 5 — Scan job foundation

Status: **In progress — verification gate remains**

Objective: create a controlled scan-job boundary that can only operate on verified, non-expired, non-disabled targets.

Planned deliverables:

- Scan job entity and Flyway migration
- Scan job states and state transitions
- Job creation endpoint tied to a target and organization
- Validation that only scannable targets can create jobs
- Idempotency and duplicate-submission protection
- Audit events for job creation and state changes
- Integration tests for authorization, tenancy, expiry, and disabled targets

Implemented so far:

- Persistent scan-job model and V4 migration
- Durable `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`, and `CANCELLED` lifecycle states
- Tenant-scoped create, list, detail, and cancel endpoints
- Idempotent job creation through the `Idempotency-Key` header
- Rejection of pending, expired, and disabled targets through the target authorization boundary
- Versioned test selection, execution records, bounded retries, cancellation checks, and per-target concurrency limits
- RabbitMQ and in-memory queue adapters
- Transactional scan-job outbox with retry backoff, terminal dead-letter state, and RabbitMQ dead-letter routing
- Cursor pagination with client-safe malformed-cursor validation

Out of scope for this phase:

- Full website discovery and browser automation
- Finding normalization and reporting
- Scheduling or recurring scans

## Phase 6 — Scan execution (legacy summary)

Status: **Complete for the current passive execution scope; see `IMPLEMENTATION_TRACE.md`**

- Worker abstraction
- Safe process or service boundary for scanner execution
- Timeouts, cancellation, and resource limits
- Scope enforcement before execution
- Job progress and failure reporting

## Phase 7 — Findings and reporting

Status: **Complete for backend reporting and artifact storage**

- Finding persistence and normalization
- Severity and evidence models
- Organization-scoped finding access
- Report generation and export
- Retention and audit policies

## Phase 7 — Website discovery foundation

Status: **In progress**

- Normalized discovered-asset persistence
- Same-origin and target path-scope enforcement
- Per-target discovery budget
- Tenant-authorized discovery asset listing and recording endpoints

### Phase 7 completion update

The bounded passive website-discovery slice is implemented: crawl runs and pages are persisted, robots.txt is honored, links are extracted within the verified target scope, response bodies are encrypted and hashed, and tenant-protected run/page APIs are available.

## Phase 8 — Findings and reporting foundation

Status: **In progress**

- Normalized finding persistence with organization fingerprints
- Severity and open/resolved lifecycle
- Target-scoped finding APIs
- CSV report export
- JSON and PDF report generation
- Scheduled report execution with persisted deliveries
- Cross-target organization reporting
- Crawl screenshot and browser-trace artifact upload, hashing, listing, and download

Rule-specific finding generation from crawl observations is implemented for HTTP status observations.

### Passive security assessment progress

The next architecture-plan phase is underway. Flyway V19 adds selectable, versioned checks for TLS certificate details, HSTS, CSP, cache policy, redirects, mixed-content references, debug/error-page signatures, and directory-listing indicators. Checks use bounded GET requests against the authorized target base URL, do not follow redirects, and cap inspected response bodies. The existing security-header, cookie, CORS, and information-disclosure checks remain available.

This is a partial implementation, not a completed phase. Source-map and linked-resource checks are deferred until plugins receive and enforce target allow/exclude path scope. Passive coverage metrics, broader finding linkage, and controlled-lab verification remain outstanding. Backend compilation and Angular production build passed for this change; the test suite and migration application were not run in this session.

A subsequent clean H2 application startup validated and applied Flyway migrations through V20 successfully. Automated tests and controlled staging traffic verification remain outstanding.

The latest result-detail increment adds a bounded sensitive-data pattern check and appends test definition details (methodology, expected evidence, detection logic, risk metadata, remediation, verification guidance, and limitations) to each stored scan result. Sensitive match values are omitted; reports contain only categories, counts, and line locations. V21 was validated and applied on clean H2 startup. Automated tests remain outstanding.

## Definition of done

Every phase must include:

1. Production code with tenant and security boundaries enforced.
2. Database migration changes where required.
3. Unit or integration tests for normal and unauthorized paths.
4. API documentation updates.
5. A passing `mvn verify` build.

## Product extension boundary

This repository now includes a lightweight browser dashboard at `/` for authenticated users. A full browser automation producer remains an external worker concern; it can submit screenshots and browser traces through the artifact API.
