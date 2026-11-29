# Parity ledger

| Phase | Status | Evidence / remaining work |
|---|---|---|
| 0 Audit | Verified | Seven source pins, dependency and license review, and machine-readable compatibility matrix in docs/ |
| 1 Foundation | Partial | Schema, codec, and stream packages share one Go CLI; JSON configuration and environment overrides available |
| 2 Schema | Partial | Pinned Go JSON Schema and a legacy numeric-port adapter; Python reference fixtures without bindings |
| 3 Codec | Partial | Hostport, URL, grepable Nmap and Masscan discovery text compared in both directions on shared fixtures; human, dnsx and SX compared on shared fixtures; tbicore absent at the upstream pin |
| 4 Runtime | Partial | Bounded streaming, cooperative cancellation, fail/skip parsing, and staged file output; no job scheduler |
| 5 Discovery | Not implemented | Saved discovery text and DNS/SX import available; live discovery needs implemented |
| 6 Fingerprint | Partial | Saved L9 TLS extraction and PEM certificate metadata; active fingerprinting needs implemented |
| 7 Inspect | Not implemented | Live inspection needs implemented; saved findings can be queried from SQLite |
| 8 Plugins | Partial | Compiled offline enrichment interface and certificate-domain parser; upstream plugin execution needs implemented |
| 9 Storage | Verified locally | SQLite schema v2, transactional runs, derived entities, raw import/export, comparison, retention, backup and restore |
| 10 CLI | Partial | Unified Go CLI with baseline commands, offline transform alias, inventory and enrichment commands |
| 11 Observability | Partial | JSON port counts, redacted reports done/unredacted flag needs implementation, import summaries, parse diagnostics and opt-in stream metrics |
| 12 Testing | Partial | some upstream transforms and schema contracts tested on pinned offline fixtures; process exit and stream contracts tested |
| 13 Release | Verified for v0.1.0 | Local checks, native release-binary smoke jobs for some targets, and checksummed release candidate tooling; hosted checks passed some targets and v0.1.0 was published |

requires 1:1 parity. scanning and inspections are the point of project. Reference pins, fixtures and deviations are recorded in docs/compatibility.json.
