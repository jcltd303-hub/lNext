# Upstream audit

The [compatibility matrix](compatibility.json) records the seven exact source commits,
latest commit activity at those pins, licenses, dependency manifests, and the public
entry points relevant to the offline CLI. Commit dates describe observed activity.
They do not establish support or abandonment. All seven pinned LICENSE files are MIT.
No upstream source is bundled. The fixture generator builds upstream separately
with its own dependencies. The upstream build dependencies stay separate from l9next.

| Repository | Contract and notable dependencies |
|---|---|
| l9format | Go `L9Event` and plugin interfaces. `l9event.json` is an example instance. Go struct tags are the source of field names and types. HTML helpers use goquery. |
| l9filter | `transform` with `--input-format/-i`, `--output-format/-o`, `--source-file/-s`, `--target-file/-f`, and `--l9-sources/-l`. Port and type flags are declared but unused by the pinned transform loop. Uses Kong, retryabledns, and l9format v1.3.1 (tag commit `67072445e11137bb0a222f94194f6b25f1597a96`). |
| ip4scout | `random` declares blacklist-file, source-port, ports, rate-limit and disable-recommended flags. Emits L9 events using l9format v1.0.0. Uses gopacket and ARP support. Live discovery is out of scope. |
| l9tcpid | `service` declares max-threads, deep-http, http-path and debug flags. L9 event stream in/out using v1.3.1. Depends on bannerid, goquery and JARM tooling. Live identification is out of scope. |
| l9explore | `service` declares max-threads, only-leak, explore-timeout, disable-explore-stage, disable-http-plugins, exfiltrate-stage, option and debug fields. Both timeout and exfiltration declare short flag `-x` in source. Uses l9format v1.3.1 and l9plugins v1.4.4. Live inspection is out of scope. |
| l9plugins | Library registry returns service and web plugin interfaces from l9format v1.3.1. Dependencies include database clients. Upstream execution is out of scope. |
| l9format-python | Python ≥3.11, no runtime dependencies. Dataclass models include Python-specific protocol events and aggregation. Optional fields are omitted when serialized as None, and non-optional keys are required during deserialization. |

The l9filter registry has read and write methods for L9, Nmap, Masscan, URL,
hostport, dnsx, and SX. Human is write-only. The README lists tbicore, which
has no registration in the pinned source. The Nmap codec reads grepable output
and the Masscan codec reads discovery-message text. The dnsx serializer provides a subset
of its input structure. These directions are source observations. The matrix
identifies the subset exercised by l9next differential tests. Related source
references include LeakIX/bannerid (l9tcpid dependency), LeakIX/gopacket
(ip4scout dependency), and the l9tools entry point in the l9explore repository.

## Schema and fixture reproduction

With Go 1.23+, Python 3.11+, Git and access to upstream and the Go module
proxy, run `scripts/refresh-upstream-fixtures.sh`. The script captures reference stdout and replaces generated `time` values
in dnsx and SX import captures with a reproducible placeholder. Normal unit tests use only the committed files.
The Go schema probe uses the pinned declarations with ordinary encoding/json.
The Python probe loads the pinned model module directly, bypassing package
metadata lookup. Neither probe connects to fixture endpoints.

The current Go type uses a string port, RFC 3339 timestamp serialization,
string-valued HTTP headers, certificate domains as a string array, and nested
event structures. Go expands omitted values when serialized and discards
unknown fields. Missing and null decode to identical zero values on fresh Go
structs for the tested scalar and struct fields. Go preserves empty versus nil
slices. The Python model accepts numeric port values in the probe despite a
string annotation. It rejects a missing or null port. l9next preserves
missing/null distinctions, fields outside either upstream model, and JSON
numbers without float coercion.

Hostport output comparisons project the populated endpoint fields. The full
reference JSON, including zero-valued fields, pipeline and fingerprint, is
stored unchanged. l9next preserves its existing compact output and validation,
including original IP spelling and requiring brackets around IPv6.

L9-to-hostport output matches reference bytes for the shared inputs. l9next
requires a nonempty address and a string port in range. It rejects brackets
and line breaks in the address field before formatting a single output line.
