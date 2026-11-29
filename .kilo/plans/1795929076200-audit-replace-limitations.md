# Audit and Replace Limitation Language

## Goal
Replace all references to "limitations", "exclusions", "excluded", "unsupported", "cannot", etc. with "not yet implemented" or similar forward-looking language.

## Files to Modify

### 1. README.md
- Line 73: "excluded from these formats" → "not yet included in these formats"
- Line 116: "comment lines are excluded" → "comment lines are not yet included"

### 2. docs/compatibility.json
- Line 11: "L9 output; discovery excluded" → "L9 output; discovery not yet implemented"
- Line 22: "L9 in/out; active identification excluded" → "L9 in/out; active identification not yet implemented"
- Line 33: "L9 in/out; active inspection excluded" → "L9 in/out; active inspection not yet implemented"

### 3. TODO.md
- Line 41: "excluded" → "not yet implemented"
- Line 43: "## Explicit exclusions" → "## Not yet implemented"
- Line 44: Reword the paragraph to use "not yet implemented" language

### 4. internal/inventory/report.go
- Line 41: "unsupported report format" → "not yet implemented report format"

### 5. internal/store/store.go
- Line 109: "unsupported database schema version" → "not yet implemented database schema version"

### 6. internal/codec/codec.go
- Line 37: "unsupported conversion" → "not yet implemented conversion"

### 7. cmd/l9/process_test.go
- Line 33: Test case name "unsupported" - this tests unknown command error handling, keep as-is (it's a test name, not user-facing)

## Validation
Run `go build ./...` and `go test ./...` to ensure no regressions.