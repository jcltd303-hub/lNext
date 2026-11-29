# Release verification

Build from a clean Git checkout using Go 1.25.5 and Python 3.11 or later.

    go test ./...
    go vet ./...
    go test -race ./...
    go build ./cmd/l9
    scripts/release.sh dist
    (cd dist && sha256sum -c SHA256SUMS)

The release script builds Linux amd64 and arm64, macOS arm64, and Windows
amd64 binaries with CGO disabled. The compiler strips filesystem paths and
build IDs and omits working-tree metadata. Build from the same commit and
toolchain for repeatable output. Checksums cover all binaries and the SPDX
document. The SPDX document lists modules observed in the compiled binaries,
the Go runtime, and the embedded SQLite engine. Its timestamp comes from
the source commit.

The GitHub Actions workflow uses a native runner for each release target.
It uploads the checksummed candidate and exercises import, backup, restore,
and export with the actual release binary on each target. Local
cross-compilation verifies binary construction. Hosted runs are required
to verify execution on the remaining targets.

## Offline processing benchmark

    go test ./internal/codec -run '^$' -bench BenchmarkNormalize -benchmem

On Linux amd64 with Go 1.25.5 and an AMD EPYC 9V74 host, raw normalization
of a synthetic 106-byte record reached 6.35 MB/s at 100 records and
9.82 MB/s at 10,000 records in one local run. The 10,000-record case
allocated about 11.3 MB cumulatively. Benchmark allocation totals are
different from peak memory. Raw conversion retains a scanner buffer and
the current event, while unique domains and legacy JSON reports retain
their distinct labels. CSV and HTML reports restrict labels to the port
range plus the unknown category. SQLite processing stores state on disk
and uses the driver's database cache.
