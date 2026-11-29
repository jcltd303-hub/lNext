# Implementation backlog

Baseline: offline prototype v0.1.0. Check boxes only with reproducible evidence.

## P0: Audit and contracts
- [x] Inventory public upstream repositories: LeakIX/l9format, l9filter, ip4scout, l9tcpid, l9explore, l9plugins, l9format-python; record other relevant repositories found during audit.
- [x] Record commit SHA, license, maintenance status, dependencies, public APIs, CLI commands/flags, schemas and codec directionality per repository.
- [x] Create a machine-readable compatibility matrix: repository, commit, feature, expected behavior, fixture, test, status, deviation.
- [x] Obtain upstream schema and compare field names, types, optional/null behavior and unknown-field retention.
- [x] Add offline golden fixtures and reference output comparisons; normalize only documented nondeterministic fields.
- [x] Verify hostport conversion against upstream, including IPv6 and port types; document any breaking migration.

## P1: Core and codecs
- [x] Split schema, codecs and runtime into packages with explicit contracts.
- [x] Add a codec registry and audit Nmap, Masscan, URL, human, dnsx, SX and tbicore directions.
- [x] Add differential fixtures for URL, grepable Nmap and Masscan discovery messages, and implement their offline import/export directions.
- [x] Add differential fixtures and implement remaining human, dnsx and SX directions.
- [x] Add bounded streaming, cancellation, record limits, malformed-input policies and diagnostics.
- [x] Add CLI compatibility aliases for supported offline conversions.
- [x] Add configuration and environment overrides.
- [x] Add a pinned Go schema profile, a legacy numeric-port adapter, JSON Schema validation, and Python serialization reference fixtures.
- [x] Test empty, malformed, oversized, Unicode and unknown-field records; add fuzz and race coverage.

## P2: Inventory and reporting
- [x] Add SQLite storage with migrations, transactions and explicit dependency decision.
- [x] Model assets, services, certificates, domains, observations, findings and runs; preserve raw observations.
- [x] Add raw observation import/export and byte-exact deduplication.
- [x] Add historical comparison, retention, backup and restore.
- [x] Extend certificate metadata extraction from saved observations and certificate fixtures.
- [x] Add CSV/HTML reporting with escaping and sensitive-data redaction.
- [x] Add offline plugin interface for fixture-based parsing and enrichment; test isolation and error handling.
- [x] Add run summaries, diagnostics and local processing metrics.

## P3: Validation and releases
- [x] Run differential tests for each supported upstream contract using pinned versions and offline fixtures.
- [x] Add CLI exit-code and stdin/stdout/stderr contract tests.
- [x] Benchmark offline processing and document memory use.
- [x] Add a native release-binary smoke job for each supported target.
- [x] Confirm hosted CI on all four supported targets ([CI run](https://github.com/jcltd303-hub/lNext/actions/runs/46223854897)) and publish [v0.1.0](https://github.com/jcltd303-hub/lNext/releases/tag/v0.1.0).
- [x] Add a platform verification matrix, release checksums, module SBOM, and reproducible build instructions.
- [x] Document migration and parity in the repository, including supported, partial, excluded and unverified features.

## Explicit exclusions
Unrestricted random Internet scanning, intrusive inspection and live exploitation are not part of the implementation. Discovery/fingerprinting compatibility is limited to importing and processing existing observations and isolated fixtures. Do not count excluded features as implemented. Literal full-suite operational parity is not a release claim.
