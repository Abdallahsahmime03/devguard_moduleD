# DevGuard - Module D: Container Security and Vulnerability Scanning

Backend implementation of **Module D** of the DevGuard platform, built on the
[Pyramid Architecture](https://github.com/thevpc/the-pyramid-architecture)
(reusable skeleton derived from `skeleton-module`).

Module D receives Docker image scan requests, analyzes the images with
**Clair** (or an offline stub), identifies vulnerable components and known
CVEs with their severity, and keeps the results available for consultation.

## Responsibilities

1. Receive scan requests for Docker images (REST, or Kafka from Module A).
2. Analyze the images through the Clair scanner adapter.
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
| `dal-clair` | Scanner adapters: real Clair v4 client and offline stub | `dal-api`, `infra` |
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

```bash
mvn clean verify
java -jar app/target/devguard-module-d-app-1.0.0-SNAPSHOT.jar
```

- REST API: `http://localhost:8080/api/scans`
- OpenAPI UI: `http://localhost:8080/api/swagger-ui.html`
- H2 console: `http://localhost:8080/api/h2-console` (development only)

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
| `devguard.scanner.mode` | `stub` (default) | Offline deterministic scanner; no Clair needed |
| | `clair` | Real Clair v4 client (`devguard.clair.base-url`, default `http://localhost:6060`) |

The stub produces the specification example for `nginx` (2 critical, 3 high,
5 medium) and can simulate outages with `devguard.scanner.stub.fail-attempts`
to exercise the retry workflow.

The real adapter resolves the image against its registry (manifest digest and
layer blobs, Docker Hub anonymous token flow), then calls the Clair v4 API:
`POST /indexer/api/v1/index_report` followed by
`GET /matcher/api/v1/vulnerability_report/{digest}`. Remote calls are guarded
by the Resilience4j `clairScanner` circuit breaker.

To run against a local Clair (for example with the compose file of the Clair
documentation):

```bash
java -jar app/target/devguard-module-d-app-1.0.0-SNAPSHOT.jar \
  --devguard.scanner.mode=clair --devguard.clair.base-url=http://localhost:6060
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
- `StubVulnerabilityScannerAdapterTest` (dal-clair) - stub determinism and
  failure simulation.

Run everything with `mvn clean verify`.

## Starting another business module

1. Copy this directory and rename Maven coordinates and Java packages.
2. Replace the domain entities, ports, facade and adapters with the new
   module's domain.
3. Keep `infra` and published APIs free of implementation dependencies.
4. Select one implementation per DAL port in `app/pom.xml`.
5. Add transport definitions and adapters only where needed.
