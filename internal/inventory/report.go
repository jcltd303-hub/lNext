package inventory

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strconv"

	"l9next/internal/codec"
	"l9next/internal/schema"
	"l9next/internal/stream"
)

type reportSummary struct {
	Events int64            `json:"events"`
	Ports  map[string]int64 `json:"ports"`
}

type portCount struct {
	Port   string
	Events int64
}

var htmlReport = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>L9 inventory report</title></head>
<body><h1>L9 inventory report</h1><p>Total observations: {{.Total}}</p>
<table><thead><tr><th scope="col">Port</th><th scope="col">Events</th></tr></thead>
<tbody>{{range .Rows}}<tr><th scope="row">{{.Port}}</th><td>{{.Events}}</td></tr>{{end}}</tbody></table>
</body></html>
`))

// Report aggregates events and writes a JSON, CSV or HTML report.
func Report(r io.Reader, w io.Writer, opts stream.Options, format string) error {
	switch format {
	case "json", "csv", "html":
	default:
		return fmt.Errorf("not yet implemented report format %q", format)
	}
	summary := reportSummary{Ports: make(map[string]int64)}
	err := codec.ReadL9(r, opts, func(event schema.Event) error {
		port := Port(event)
		if format != "json" {
			// Only decimal port numbers become labels in shareable reports.
			n, err := strconv.ParseUint(port, 10, 16)
			port = ""
			if err == nil && n > 0 {
				port = strconv.FormatUint(n, 10)
			}
		}
		if port == "" {
			port = "unknown"
		}
		summary.Ports[port]++
		summary.Events++
		return nil
	})
	if err != nil {
		return err
	}
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}
	rows := make([]portCount, 0, len(summary.Ports))
	for port, count := range summary.Ports {
		rows = append(rows, portCount{port, count})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Port < rows[j].Port })
	if format == "html" {
		return htmlReport.Execute(w, struct {
			Total int64
			Rows  []portCount
		}{summary.Events, rows})
	}
	csvWriter := csv.NewWriter(w)
	if err := csvWriter.Write([]string{"port", "events"}); err != nil {
		return err
	}
	for _, row := range rows {
		if err := csvWriter.Write([]string{row.Port, strconv.FormatInt(row.Events, 10)}); err != nil {
			return err
		}
	}
	csvWriter.Flush()
	return csvWriter.Error()
}
