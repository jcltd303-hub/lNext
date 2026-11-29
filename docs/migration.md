# Offline migration guide

The six baseline commands remain available. Raw L9 normalization preserves
unknown fields and JSON types. The optional Go profile validates known
properties and converts legacy positive numeric ports through 65535 to
strings. It preserves extensions and leaves absent fields absent.

| Workflow | Command | Compatibility |
|---|---|---|
| Offline l9filter transform | `l9 transform -i hostport -o l9` | Supports the L9-centered directions in the matrix and the source/target flag aliases. |
| Convert a saved event to an endpoint | `l9 convert --from l9 --to hostport` | Host is preferred over IP. The endpoint must have a valid string port. |
| Adapt legacy JSONL before a typed consumer | `l9 normalize --schema l9-go` | Optional/null fields and extensions follow the l9next raw contract. |
| Load saved events and preserve history | `l9 import --db inventory.sqlite` | Each import records a run and keeps source observations. |
| Share a port count report | `l9 report --format html` | Aggregate port counts omit event-level and nonnumeric label data. |

l9next hostport input preserves IP spelling, accepts comments and blank
lines, requires IPv6 brackets and checks port range. Upstream may add a
pipeline, fingerprint, zero time, or default nested structures to conversion
output. l9next emits compact events. Nmap reads all open ports in a grepable
row. Masscan reads discovery-message text. URL import covers HTTP(S) and
rejects userinfo. dnsx uses saved A and CNAME values, and SX retains the
saved MAC. These directions have differential evidence in the
[compatibility matrix](compatibility.json).

The pinned l9filter registry has no tbicore codec. Python reference fixtures
exercise serialization behavior. Native Python bindings and full-suite
parity are unverified. Active discovery, active identification, inspection,
and upstream plugin execution are outside the offline CLI scope.
