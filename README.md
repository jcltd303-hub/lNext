# l9next 0.1.0
Dependency-free Go prototype for offline processing of authorized asset inventory observations. No network connections are made. This is not a drop-in replacement for the LeakIX suite.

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
See PARITY.md and docs/upstream-audit.md for reference pins, fixture reproduction and compatibility deviations. No upstream code is bundled. Network discovery, active identification and inspection, plugin execution, database storage, Python bindings and other codecs are not implemented. CI configuration is provided but remote CI has not run.
