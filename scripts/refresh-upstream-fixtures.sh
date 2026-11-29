#!/bin/sh
# Regenerate synthetic fixtures from the pinned upstream implementations.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
fixtures="$root/testdata/upstream"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
checkout() {
    git init -q "$scratch/$1"
    git -C "$scratch/$1" fetch -q --depth=1 "https://github.com/LeakIX/$1.git" "$2"
    git -C "$scratch/$1" checkout -q --detach FETCH_HEAD
}
checkout l9filter 80f4fcd08339021f641c1aee0c08a48fca5210b4
checkout l9format b919bb6d14ccf237f67058d409e69e20db3406a8
checkout l9format-python 2ca36239d6c68460b3814c0eb5dbce408f7f50f3

(cd "$scratch/l9filter" && go build -mod=readonly -o "$scratch/l9filter-ref" ./cmd/l9filter)
for name in hostport hostport-deviations; do
    "$scratch/l9filter-ref" transform -i hostport -o l9 \
        < "$fixtures/$name.txt" > "$scratch/$name.reference.jsonl"
done
"$scratch/l9filter-ref" transform -i l9 -o hostport \
    < "$scratch/hostport.reference.jsonl" > "$scratch/l9-hostport.reference.txt"

for format in url nmap masscan; do
    "$scratch/l9filter-ref" transform -i "$format" -o l9 \
        < "$fixtures/$format.txt" > "$scratch/$format.reference.jsonl"
    "$scratch/l9filter-ref" transform -i l9 -o "$format" \
        < "$scratch/$format.reference.jsonl" > "$scratch/l9-$format.reference.txt"
done

for format in dnsx sx; do
    "$scratch/l9filter-ref" transform -i "$format" -o l9 \
        < "$fixtures/$format.jsonl" > "$scratch/$format.raw"
    python3 -c 'import json, sys
for line in sys.stdin:
    value = json.loads(line)
    value["time"] = "<generated>"
    print(json.dumps(value, separators=(",", ":")))' < "$scratch/$format.raw" > "$scratch/$format.reference.jsonl"
    head -n 1 "$scratch/hostport.reference.jsonl" > "$scratch/ipv4-l9.jsonl"
    "$scratch/l9filter-ref" transform -i l9 -o "$format" \
        < "$scratch/ipv4-l9.jsonl" > "$scratch/l9-$format.reference.jsonl"
done
"$scratch/l9filter-ref" transform -i l9 -o human \
    < "$fixtures/human-input.jsonl" > "$scratch/l9-human.reference.txt"

# The event declarations only import time. Run them without unrelated
# upstream application dependencies, changing only the package declaration.
mkdir "$scratch/probe"
sed 's/^package l9format$/package main/' "$scratch/l9format/l9event.go" > "$scratch/probe/event.go"
cat > "$scratch/probe/main.go" <<'GO'
package main

import (
    "bufio"
    "encoding/json"
    "os"
    "reflect"
    "strings"
    "time"
)

func jsonType(typ reflect.Type, nullable bool) map[string]any {
    result := make(map[string]any)
    var kind string
    if typ == reflect.TypeOf(time.Time{}) {
        kind = "string"
        result["format"] = "date-time"
    } else {
        switch typ.Kind() {
        case reflect.Struct:
            kind = "object"
            properties := make(map[string]any)
            for i := 0; i < typ.NumField(); i++ {
                field := typ.Field(i)
                name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
                properties[name] = jsonType(field.Type, true)
            }
            result["properties"] = properties
        case reflect.String:
            kind = "string"
        case reflect.Bool:
            kind = "boolean"
        case reflect.Int, reflect.Int64:
            kind = "integer"
        case reflect.Uint8:
            kind = "integer"
            result["minimum"], result["maximum"] = 0, 255
        case reflect.Float64:
            kind = "number"
        case reflect.Slice:
            if typ.Elem().Kind() == reflect.Uint8 {
                return map[string]any{"anyOf": []any{
                    map[string]any{"type": []string{"string", "null"}, "contentEncoding": "base64"},
                    map[string]any{"type": "array", "items": jsonType(typ.Elem(), true)},
                }}
            }
            kind = "array"
            result["items"] = jsonType(typ.Elem(), true)
        case reflect.Map:
            kind = "object"
            result["additionalProperties"] = jsonType(typ.Elem(), true)
        default:
            panic(typ.String())
        }
    }
    result["type"] = kind
    if nullable {
        result["type"] = []string{kind, "null"}
    }
    return result
}

func main() {
    if len(os.Args) == 2 && os.Args[1] == "schema" {
        schema := jsonType(reflect.TypeOf(L9Event{}), false)
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        schema["title"] = "LeakIX Go L9Event at b919bb6"
        output := json.NewEncoder(os.Stdout)
        output.SetIndent("", "  ")
        if err := output.Encode(schema); err != nil {
            panic(err)
        }
        return
    }
    scanner := bufio.NewScanner(os.Stdin)
    output := json.NewEncoder(os.Stdout)
    for scanner.Scan() {
        var event L9Event
        err := json.Unmarshal(scanner.Bytes(), &event)
        if err != nil {
            if err := output.Encode(map[string]bool{"accepted": false}); err != nil {
                panic(err)
            }
            continue
        }
        if err := output.Encode(map[string]any{"accepted": true, "event": event}); err != nil {
            panic(err)
        }
    }
    if err := scanner.Err(); err != nil {
        panic(err)
    }
}
GO
go run "$scratch/probe/main.go" "$scratch/probe/event.go" \
    < "$fixtures/schema-input.jsonl" > "$scratch/go-schema.reference.jsonl"

go run "$scratch/probe/main.go" "$scratch/probe/event.go" schema > "$scratch/l9-go.schema.json"

PYTHONPATH="$scratch/l9format-python" python3 - "$scratch/go-schema.reference.jsonl" \
    > "$scratch/python-schema.reference.jsonl" <<'PY'
import json
import os
import sys
import runpy
from pathlib import Path

model = runpy.run_path(str(Path(os.environ["PYTHONPATH"]) / "l9format" / "l9format.py"))
L9Event = model["L9Event"]
ValidationError = model["ValidationError"]

with open(sys.argv[1], encoding="utf-8") as f:
    event = json.loads(next(f))["event"]
event["extension"] = True
for name, value in [
    ("string", event),
    ("numeric", dict(event, port=443)),
    ("null", dict(event, port=None)),
    ("missing", {k: v for k, v in event.items() if k != "port"}),
]:
    try:
        result = L9Event.from_dict(value).to_dict()
    except (ValidationError, TypeError, ValueError):
        print(json.dumps({"case": name, "accepted": False}))
    else:
        print(json.dumps({"case": name, "accepted": True, "event": result}))
PY
cp "$scratch/"*.reference.* "$fixtures/"

cp "$scratch/l9-go.schema.json" "$root/internal/schema/"
cp "$scratch/l9format/LICENSE" "$root/internal/schema/l9format.LICENSE"
