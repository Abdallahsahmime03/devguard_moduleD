# DevGuard - Module D: Container Security and Vulnerability Scanning

Backend implementation of **Module D** of the DevGuard platform, built on the
[Pyramid Architecture](https://github.com/thevpc/the-pyramid-architecture)
(reusable skeleton derived from `skeleton-module`).

Module D receives Docker image scan requests, analyzes the images with
**Trivy** (or an offline stub), identifies vulnerable components and known
CVEs with their severity, and keeps the results available for consultation.

## Responsibilities

1. Receive scan requests for Docker images (REST, or Kafka from Module A).
2. Analyze the images through the Trivy scanner adapter.
3. Identify the vulnerable components and dependencies.
4. Detect known vulnerabilities and their severity (Critical, High, Medium, Low).
5. Expose the technical details of each vulnerability.
6. Store the results and make them queryable (state, attempts, history).
7. Retry failed scans up to the configured number of new attempts.

## Layer and dependency rules

| Artifact | Purpose | Allowed module dependencies |
|---|---|---|
| `infra` | Shared domain model: `ScanJob`, `Vulnerability`, `ScanSummary`, enums, DTOs | None |
| `dal-api` | Persistence and outbound capability contracts: `ScanJobRepository`, `VulnerabilityRepository`, `VulnerabilityScannerPort`, `ScanResultPublisher`, `ScanRequestSink` | `infra` |
| `dal-jpa` | Relational adapter for scan jobs and vulnerabilities | `dal-api`, `infra` |
| `dal-trivy` | Scanner adapters: Trivy engine runner and offline stub | `dal-api`, `infra` |
| `dal-messaging` | Kafka adapter: scan request consumer and result publisher | `dal-api`, `infra` |
| `service-api` | Published module facade: `ScanService` | `infra` |
| `service-impl` | Business rules, scan lifecycle and retries | `service-api`, `dal-api` |
| `ws-rest` | Inbound REST transport | `service-api` |
| `app` | Selects and wires implementations and transports | Selected artifacts only |

`ws-*` calls the facade through `service-api`; `service-impl` reaches remote
resources only through `dal-api`; concrete adapters meet only in `app`.
ArchUnit rules in `PyramidBoundaryTest` enforce this at compile time.

`dal-messaging`'s Kafka listener depends on the `ScanRequestSink` contract
declared in `dal-api` (implemented by `service-impl`), so the messaging
adapter never depends on the business implementation.

## Build and run

Prerequisites: JDK 21, Maven, Docker (for PostgreSQL), Node 20+ (for the frontend).

### 1. Database (PostgreSQL)

```bash
docker start devguard-postgres   # already created; or first time:
docker run -d --name devguard-postgres --restart unless-stopped \
  -e POSTGRES_USER=devguard -e POSTGRES_PASSWORD=devguard \
  -e POSTGRES_DB=devguard -p 5432:5432 \
  -v devguard-pgdata:/var/lib/postgresql/data postgres:16-alpine
```

Schema (`scan_jobs`, `scan_vulnerabilities`) is auto-created by Hibernate on
first start. Connection settings live in `application.properties`; an offline
fallback profile keeps H2 for quick demos:

```bash
java -jar app/target/devguard-module-d-app-1.0.0-SNAPSHOT.jar \
  --spring.profiles.active=h2
```

Tests always run on H2 (see `app/src/test/resources/application.properties`),
so `mvn clean verify` needs no database.

### 2. Backend

```bash
mvn clean verify
java -jar app/target/devguard-module-d-app-1.0.0-SNAPSHOT.jar
```

- REST API: `http://localhost:8080/api/scans`
- OpenAPI UI: `http://localhost:8080/api/swagger-ui.html`
- H2 console: `http://localhost:8080/api/h2-console` (only with the `h2` profile)

### 3. Frontend (React + Vite)

The dashboard in `../frontend/` (sibling of this module) talks to the backend
through a dev proxy (`/api` → `http://localhost:8080`, see `vite.config.ts`):

```bash
cd ../frontend
npm install
npm run dev        # http://localhost:5173
npm run build      # production bundle in frontend/dist
```

Features: submit a scan, live scan list (auto-refresh), status/attempts,
severity stat cards, vulnerability table with severity filter and expandable
CVE details, backend connection indicator.

### REST API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/scans` | Submit a scan request (`projectId`, `imageName`, `imageTag`, `maxRetries`) |
| `GET` | `/api/scans` | List scans (`?projectId=` optional) |
| `GET` | `/api/scans/{id}` | State, attempts and last error of a scan |
| `GET` | `/api/scans/{id}/vulnerabilities?severity=CRITICAL` | Detected vulnerabilities, filterable by severity |
| `GET` | `/api/scans/{id}/summary` | Counts per severity |
| `GET` | `/api/scans/count` | Total number of scans |

## Scanner selection

| Property | Values | Effect |
|---|---|---|
| `devguard.scanner.mode` | `trivy` (default) | Real Trivy engine (`devguard.trivy.binary`, default `trivy` on PATH) |
| | `stub` | Offline deterministic scanner; no Trivy needed (forced in tests) |

The stub produces the specification example for `nginx` (2 critical, 3 high,
5 medium) and can simulate outages with `devguard.scanner.stub.fail-attempts`
to exercise the retry workflow.

The real adapter runs `trivy image --format json <image>:<tag>` as a local
process: Trivy reads the image straight from the Docker daemon (or pulls it
when absent) - no image export, upload or registry resolution - and its JSON
report is mapped onto CVE id, severity, affected package, fixed version,
description and advisory link. The call is guarded by the Resilience4j
`trivyScanner` circuit breaker; non-zero exits, timeouts and unparsable
output surface as `ScannerException` and feed the retry workflow.

To scan with the real engine (install Trivy first: https://trivy.dev):

```bash
java -jar app/target/devguard-module-d-app-1.0.0-SNAPSHOT.jar \
  --devguard.scanner.mode=trivy
```

## Kafka integration (optional)

Messaging is **off by default** so the assembly runs without a broker.

- `devguard.messaging.enabled=true` publishes completed scan results to
  `devguard.scan.results` (outbound, `dal-messaging`).
- `devguard.messaging.consumer.enabled=true` consumes scan requests from
  `devguard.scan.requests` and forwards them to the service facade through
  the `ScanRequestSink` contract (inbound slot for Module A).

Both are enabled by the `kafka` profile:

```bash
java -jar app/target/devguard-module-d-app-1.0.0-SNAPSHOT.jar \
  --spring.profiles.active=kafka \
  --spring.kafka.bootstrap-servers=localhost:9092
```

## Scan lifecycle

```
submitScan -> PENDING -> RUNNING -> COMPLETED
                             |           (vulnerabilities stored)
                             | technical failure
                             v
                     attempts <= maxRetries ? PENDING (new attempt) : FAILED
```

The technical state is independent from the security result: a scan completes
even when critical vulnerabilities are found.

## Tests

- `PyramidBoundaryTest` - ArchUnit rules for the layer boundaries.
- `DevGuardApplicationTest` - assembly: scan runs end to end through JPA.
- `ScanControllerTest` - REST transport with MockMvc.
- `ScanRetryTest` - retry then success, and retry exhaustion.
- `ScanWorkflowTest` (service-impl) - lifecycle, retries, defaults, queries
  with in-memory adapters.
- `StubVulnerabilityScannerAdapterTest` (dal-trivy) - stub determinism and
  failure simulation.
- `TrivyScannerAdapterTest` (dal-trivy) - Trivy JSON report mapping, error
  handling for missing binary and unparsable output.

Run everything with `mvn clean verify`.

## Starting another business module

1. Copy this directory and rename Maven coordinates and Java packages.
2. Replace the domain entities, ports, facade and adapters with the new
   module's domain.
3. Keep `infra` and published APIs free of implementation dependencies.
4. Select one implementation per DAL port in `app/pom.xml`.
5. Add transport definitions and adapters only where needed.
