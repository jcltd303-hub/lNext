# Parity ledger

| Phase | Status | Evidence / remaining work |
|---|---|---|
| 0 Audit | Blocked | Upstream git access failed; pin sources and record licenses, public contracts, fixtures |
| 1 Foundation | Partial | Go module, CLI, CI config; configuration and shared runtime outstanding |
| 2 Schema | Partial | Raw JSON event preservation and streaming; exact typed schema and Python bindings outstanding |
| 3 Codec | Partial | Hostport to provisional L9 and L9 normalization; remaining codecs and upstream comparisons outstanding |
| 4 Runtime | Partial | Sequential streaming, error propagation, staged file output; no job scheduler |
| 5 Discovery | Not implemented | No network discovery; import existing observations |
| 6 Fingerprint | Partial | Existing TLS metadata extraction only; no active fingerprinting |
| 7 Inspect | Not implemented | No inspection engine |
| 8 Plugins | Not implemented | No plugin SDK or execution |
| 9 Storage | Not implemented | JSONL file output only; no SQLite |
| 10 CLI | Partial | Six commands; legacy aliases and other commands outstanding |
| 11 Observability | Partial | Port/event count report only |
| 12 Testing | Partial | Local unit, fuzz seed and CLI tests; no upstream differential tests |
| 13 Release | Partial | Local build and CI configuration; no signed or published release |

No claim of 1:1 parity. Unrestricted scanning and intrusive inspections are outside this implementation. Next gate: obtain pinned upstream sources and compare offline fixtures and schema contracts.
