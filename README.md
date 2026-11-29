# l9next 0.1.0
Go CLI for offline processing of authorized asset inventory observations. No network connections are made. This is not a drop-in replacement for the LeakIX suite.

## Build
Requires Go 1.23 or later.

    go build -o l9 ./cmd/l9
    go test ./...
    go vet ./...

## Commands

    ./l9 convert --from hostport --to l9 < targets.txt
    ./l9 convert --from l9 --to hostport < events-with-string-ports.jsonl
    ./l9 normalize --input testdata/services.jsonl
    ./l9 domains --unique < testdata/services.jsonl
    ./l9 certificates < testdata/services.jsonl
    ./l9 report < testdata/services.jsonl

All processing commands accept --input and --output (default standard streams). File output is staged and renamed on success. Unknown event fields are preserved as raw JSON values during normalization. A single record is limited to 16 MiB; unique domain extraction keeps a set in memory. Hostport conversion emits a compact event with a string port and either ip or host. Its endpoint fields have been compared to pinned upstream output.

## Status
See PARITY.md and docs/upstream-audit.md for reference pins, fixture reproduction and compatibility deviations. No upstream code is bundled. Network discovery, active identification and inspection, plugin execution, Python bindings and other codecs are not implemented. CI configuration is provided but remote CI has not run.

## Stream controls

`--max-record-bytes` changes the scanner buffer bound. Defaults are 16 MiB
for L9 and 64 KiB for hostport. The line terminator must fit in the
buffer. `--malformed skip` reports malformed input records on stderr and
continues with the next line. Scanner errors, oversized records, invalid
output data and write failures stop processing. Cancellation is checked
between records and before renaming staged output. A blocked reader must
return before a cancellation check can run.

`transform -i FORMAT -o FORMAT` accepts the supported offline conversions
with l9filter-style file flag aliases `-s` and `-f`.

Supported offline conversion pairs involve L9 and one of `hostport`, `url`,
`nmap`, `masscan`, `dnsx`, or `sx`. Human output is available as `--to human`. URL input accepts HTTP(S) without userinfo. Nmap input
reads open ports from grepable records. Masscan input reads
`Discovered open port …` messages. See the compatibility matrix for the
tested projections and constraints.

Processing commands accept `--config FILE` (or `L9NEXT_CONFIG`). The JSON
keys are `input`, `output`, `max_record_bytes`, and `malformed`. Explicit
flags override the corresponding `L9NEXT_INPUT`, `L9NEXT_OUTPUT`,
`L9NEXT_MAX_RECORD_BYTES`, and `L9NEXT_MALFORMED` environment values.
Environment values override the configuration file. An explicit empty
`--config` disables the environment-provided file.

## SQLite observations

    ./l9 import --db inventory.sqlite < testdata/services.jsonl
    ./l9 export --db inventory.sqlite
    ./l9 export --db inventory.sqlite --run 1

Import validates JSON objects, preserves the line contents, and atomically
commits one run and its observations. SQLite stores one copy of each
byte-identical record. Export defaults to unique records in insertion order.
Exporting one run restores its input order and duplicates. Blank lines and
line terminators are omitted from storage. The JSON import summary is emitted
after commit, so a summary write failure can occur after records are durable.

SQLite uses the pinned ncruces Go driver and embedded SQLite WASM. It works
with the existing Go toolchain and requires neither CGO nor a system SQLite
installation. The versioned store recognizes its SQLite application ID and
rejects unrelated databases. New database files use mode 0600 where supported.

## Reports and certificates

`report --format csv` and `report --format html` emit aggregate counts only.
They group invalid or nonnumeric port labels under `unknown`. Original IPs,
hosts, event fields, and free-text labels are excluded from these formats.
The default JSON report retains the original port label behavior.

`certificates --from pem` extracts the subject, DNS names, issuer, validity
dates, serial number, algorithms, and SHA-256 fingerprint of saved PEM
certificates. It does not perform chain validation. The PEM bundle must fit
`--max-record-bytes` (16 MiB by default). The default L9 mode still extracts
certificate objects from saved events.

## Go schema profile

`normalize --schema l9-go` validates known event fields against the pinned Go
wire schema. Positive numeric ports through 65535 become strings. Nulls,
omitted fields, and unknown fields retain their original representation.
The default `raw` profile accepts any JSON object. The schema uses JSON Schema
2020-12 with date-time assertions and a pinned validator. It describes wire
shape and does not emulate Go integer rounding, base64 decoding, or zero-value
serialization.

### Database maintenance

    ./l9 compare --db inventory.sqlite --before 1 --after 2
    ./l9 backup --db inventory.sqlite --backup inventory-backup.sqlite
    ./l9 restore --db restored.sqlite --backup inventory-backup.sqlite
    ./l9 prune --db inventory.sqlite --before 2025-01-01T00:00:00Z

Comparison counts byte-identical observation sets. Retention removes runs
strictly older than the UTC cutoff and observations absent from all retained
runs. Backup and restore require a new destination on a filesystem that
supports hard links. They publish a consistent SQLite snapshot without
overwrites. The schema exposes SQL views for assets, services, certificates,
domains, and findings, keyed back to raw observations. Schema v1 still
exports, and the next import migrates it transactionally to v2.

## Offline enrichment and metrics

`enrich --plugin certificate-domains` adds sorted, deduplicated DNS names
from saved TLS observations under `l9next_enrichment`. Existing event
fields and other enrichment entries are retained. A name collision fails
before writing the event. The CLI loads compiled offline parsers only.

Line-based input commands accept `--metrics` to emit one JSON summary on
stderr with record counts, elapsed milliseconds and final status. Blank and
comment lines are excluded. Diagnostics precede the summary when present.

## Compatibility and releases

See the [migration guide](docs/migration.md) for offline command mappings and
wire-format differences, and [release verification](docs/release.md) for
building and checking release candidates.
