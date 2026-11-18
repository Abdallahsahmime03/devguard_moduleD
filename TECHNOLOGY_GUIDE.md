# Technology placement guide

This guide describes where Module D's technologies live. Start with the
README dependency table before adding a library to a POM.

| Requirement | Module state | Where it lives |
|---|---|---|
| Spring, Servlet, REST | Working | `app`, `ws-rest` |
| JPA (H2) | Working | `dal-jpa`; driver and datasource settings in `app` |
| Clair v4 scanner | Working client | `dal-clair` (`ClairScannerAdapter`) |
| Offline scanner stub | Working (default) | `dal-clair` (`StubVulnerabilityScannerAdapter`) |
| Kafka messaging | Implemented, off by default | port in `dal-api`, adapter in `dal-messaging`, `kafka` profile in `app` |
| Pyramid boundaries | ArchUnit tests | `PyramidBoundaryTest` in `app` |
| Circuit breaker | Resilience4j AOP in `app` | `clairScanner` instance around the Clair client |
| Logback | Spring Boot starter logging | `app` configuration |
| gRPC, MongoDB, remote REST client | Reserved slots | `ws-grpc`, `dal-mongodb`, `service-rest-cli` |

## POM rules

- Keep protocol and database dependencies out of `infra`, `dal-api`, and `service-api`.
- Put Spring Data JPA in `dal-jpa`; the Clair/registry HTTP client and
  Jackson mapping in `dal-clair`; spring-kafka in `dal-messaging`.
- Add an adapter to `app/pom.xml` only when its implementation and
  configuration exist.
- Keep Java, Spring Boot, Resilience4j and plugin versions centralized in
  the root POM (including `resilience4j-annotations`, which the Resilience4j
  BOM does not manage).
- The compiler runs with `-parameters` so Spring MVC can resolve
  `@PathVariable` names.

## Scanner selection

`devguard.scanner.mode` selects exactly one implementation of
`VulnerabilityScannerPort` through `@ConditionalOnProperty`:

- `stub` (default): deterministic offline results, no external system.
- `clair`: real Clair v4 (`devguard.clair.base-url`), manifest resolved from
  the image registry (`devguard.registry.*`), calls guarded by the
  `clairScanner` circuit breaker.

Never enable two adapters for the same port without an explicit selection.

## Messaging placement

The Kafka listener is an inbound consumer but lives in `dal-messaging` to
respect the layer dependency table (`dal-messaging -> dal-api, infra`). It
depends on the `ScanRequestSink` contract, implemented by `service-impl`.
Both consumer and publisher are conditional beans: the default assembly
starts without a broker. Enable them with `-Dspring.profiles.active=kafka`.

## Resilience placement

A circuit breaker fits the remote, potentially failing Clair HTTP calls and
is annotated on `ClairScannerAdapter.scan`. Business retries (attempt count,
PENDING/FAILED transitions) are a domain workflow implemented in
`ScanRunner`/`ScanResultWriter` - they are not Resilience4j retries.

## Verification

Run `mvn clean verify` from the module root:

- `PyramidBoundaryTest` - compile-time layer direction, including the rule
  that adapters are only referenced by the application.
- `ScanWorkflowTest` - lifecycle, retry policy and queries with in-memory
  adapters.
- `StubVulnerabilityScannerAdapterTest` - stub determinism and failure
  simulation.
- `DevGuardApplicationTest`, `ScanControllerTest`, `ScanRetryTest` - wiring,
  REST transport and the retry workflow against the real JPA adapter.
