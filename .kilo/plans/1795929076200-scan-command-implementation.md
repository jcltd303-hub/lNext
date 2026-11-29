# Plan: Implement l9 scan command per pip.txt requirements

## Context

The `l9` CLI lacks a `scan` command. pip.txt defines a 7-step scan pipeline:
1. Take targets.txt and subtract noscan.conf to generate master target list
2. Select a totally random target that hasn't been scanned on this scan version
3. Scan it using raw, jarm, plugins, top 100 ports, etc. while enumerating services and secrets
4. Save results including discovered services and secrets to sqlite idempotent with scan version to sqlite
5. Repeat until all targets are scanned
6. Increment scan version
7. Go to step 2

Current codebase state:
- Available internal packages: codec, enrich, inventory, schema, store, stream
- Missing packages: discover, explore, identify, plugins (exist in git per user)
- l9plugins/ exists as separate Go module with 12 TCP + 11 web plugins (ported to l9next per user)
- store package has SQLite with idempotent insert (`ON CONFLICT(digest) DO NOTHING`)
- No scan command exists yet
- Makefile builds without `-tags raw`

## Decisions (confirmed with user)

| Decision | Value |
|----------|-------|
| Missing packages (discover, explore, identify) | Recover from git history |
| l9plugins dependency | Already ported to l9next - no external dependency needed |
| Port determination | Dynamic from plugin interface via `GetPorts()` method |
| SQLite scan schema | Extend store migration with scan_versions and scanned_ips tables |
| Raw socket build | Always raw build (`go build -tags raw`) |
| Scan CLI flags | Minimal: `--targets`, `--blacklist-file`, `--db`, `--ports`, `--scan-version`, --rate-limit, --max-goroutines, --max-results, --raw |

## Ordered task list

### 1. Recover missing packages from git
- Restore `internal/discover/`, `internal/explore/`, `internal/identify/` from git history
- Verify they compile with `go build ./...`

### 2. Add `GetPorts()` method to plugin interface
- Add `GetPorts() []int` method to `l9format.ServicePluginInterface` in l9plugins
- Implement `GetPorts()` on each TCP and web plugin returning default ports (e.g., Redis 6379, Elasticsearch 9200, MongoDB 27017, etc.)
- Collect all unique ports from all plugins for the scan port list

### 3. Extend store migration with scan tables
- Add `scan_versions` table: id, version, created_at
- Add `scanned_ips` table: id, version, ip, scanned_at
- Add migration to store.go `migration` constant or new migration constant
- Add `GetOrCreateScanVersion(ctx, db, requested)`, `GetScannedIPs(ctx, db, version)`, `MarkScanned(ctx, db, version, ip)`, `SetScanVersion(ctx, db, version)` functions

### 4. Create `cmd/l9/scan.go` with `runScan()` function
- Implement pip.txt pipeline: parse targets, subtract blocklist, random unscanned target selection, scan loop, version increment
- Integrate raw socket scanning via discover package with `-tags raw`
- Integrate plugin-based exploration using l9plugins TCP and web plugins
- Use store.Import for idempotent SQLite persistence (existing `ON CONFLICT(digest) DO NOTHING`)

### 5. Add `scan` command case to `cmd/l9/main.go`
- Add `--targets`, `--blacklist-file`, `--db`, `--ports`, `--scan-version`, `--rate-limit`, `--max-goroutines`, `--max-results`, `--raw` flags
- Add `case "scan":` to both flag switch and process switch
- Add scan command to usage string

### 6. Update Makefile for raw build
- Add `raw` target: `go build -tags raw -o l9_raw ./cmd/l9`
- Update `build` target or add note that raw builds use `-tags raw`

### 7. Install libpcap-dev
- Install libpcap-dev system package (required for raw socket scanning)

### 8. Validate
- `go build ./...` compiles without errors
- `go test ./...` passes all tests
- `l9 scan --targets targets.txt --ports "27017,9200,6379" --db /tmp/scan.db` runs without errors
- Scan database contains idempotent records (re-import same data doesn't duplicate)
- Raw binary built with `-tags raw` works with raw socket scanning

## Risks

- **Missing packages**: If discover/explore/identify don't compile cleanly from git, plan needs adjustment
- **Raw socket permissions**: Raw scanning requires root/CAP_NET_RAW; document this requirement
- **Plugin port extraction**: Some plugins may not declare ports clearly; need manual verification
- **SQLite schema compatibility**: Adding scan tables to existing migration may affect existing databases

## Validation

- Run `go build ./...` and confirm no compilation errors
- Run `go test ./...` and confirm all tests pass
- Run `l9 scan --targets targets.txt --ports "<plugin-ports>" --db /tmp/scan.db` and confirm it executes
- Re-run scan with same database and confirm idempotency (no duplicate observations)
- Build with `make raw` and confirm `l9_raw` binary is created
- Install libpcap-dev and confirm raw socket scanning works

## Open questions

- None - all key decisions confirmed with user
