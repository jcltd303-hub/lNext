#!/bin/sh
# Exercise an actual release binary against the synthetic repository fixture.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
binary=$1
fixture="$root/testdata/services.jsonl"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

chmod +x "$binary"
"$binary" version | grep -q '^l9next '
"$binary" import --db "$scratch/inventory.sqlite" --input "$fixture"
"$binary" backup --db "$scratch/inventory.sqlite" --backup "$scratch/backup.sqlite"
"$binary" restore --db "$scratch/restored.sqlite" --backup "$scratch/backup.sqlite"
"$binary" export --db "$scratch/restored.sqlite" --run 1 --output "$scratch/export.jsonl"
# Git may check out the input with CRLF on Windows.
tr -d '\r' < "$fixture" > "$scratch/expected.jsonl"
cmp "$scratch/expected.jsonl" "$scratch/export.jsonl"
