#!/bin/sh
# Build release candidates and their inventories without publishing them.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
if [ "$(go env GOVERSION)" != go1.25.5 ]; then
    echo 'Release builds require Go 1.25.5.' >&2
    exit 1
fi
if [ -n "$(git status --porcelain)" ]; then
    echo 'Build release candidates from a clean checkout.' >&2
    exit 1
fi
out=${1:-dist}
mkdir -p "$out"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
commit=$(git rev-parse HEAD)
for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
    os=${target%/*}
    arch=${target#*/}
    name="l9-$os-$arch"
    if [ "$os" = windows ]; then
        name="$name.exe"
    fi
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags=-buildid= -o "$scratch/$name" ./cmd/l9
done
python3 "$root/scripts/release-inventory.py" "$scratch" "$commit"
for file in "$scratch"/l9-* "$scratch"/SHA256SUMS "$scratch"/sbom.spdx.json; do
    cp "$file" "$out/"
done
