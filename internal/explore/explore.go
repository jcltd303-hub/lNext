// Package explore provides plugin-based exploration of discovered services.
package explore

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/LeakIX/l9format"
	"github.com/LeakIX/l9plugins"
	"l9next/internal/schema"
	"l9next/internal/stream"
)

// PluginWithPorts extends l9format.ServicePluginInterface with port declarations.
type PluginWithPorts interface {
	l9format.ServicePluginInterface
	GetPorts() []int
}

// ExploreConfig holds configuration for the explore stage.
type ExploreConfig struct {
	MaxThreads         int
	ExploreTimeout     int
	DisableExplore     bool
	DisableHTTPPlugins bool
	Exfiltrate         bool
	Option             string
	Debug              bool
	Context            context.Context
}

// StreamExplore reads identify events from input, runs matching plugins against
// each service, and writes explore events to output. Only plugins whose declared
// ports include the event's port are run, and every plugin call is bounded by a
// timeout so a single unresponsive service cannot stall the pipeline.
func StreamExplore(r io.Reader, w io.Writer, opts stream.Options, config ExploreConfig, plugins []PluginWithPorts) error {
	if config.DisableExplore {
		return nil
	}

	timeout := time.Duration(config.ExploreTimeout) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	decoder := json.NewDecoder(r)
	encoder := json.NewEncoder(w)

	for decoder.More() {
		var ev schema.Event
		if err := decoder.Decode(&ev); err != nil {
			if err == io.EOF {
				break
			}
			return err
		}

		ip := ev.String("ip")
		portStr := ev.String("port")
		protocol := ev.String("protocol")
		if ip == "" || portStr == "" {
			continue
		}
		port, _ := strconv.Atoi(portStr)

		for _, plugin := range plugins {
			if config.DisableHTTPPlugins && plugin.GetStage() == l9format.STAGE_EXPLORE {
				continue
			}
			if !portMatches(plugin.GetPorts(), port) {
				continue
			}

			event := l9format.L9Event{
				EventType: "identify",
				Ip:        ip,
				Port:      portStr,
				Protocol:  protocol,
			}
			event.Service.Software.Name = ev.String("service.software.name")

			pluginCtx, cancel := context.WithTimeout(nonNilContext(config.Context), timeout)
			hasLeak := plugin.Run(pluginCtx, &event, nil)
			cancel()

			if hasLeak {
				ev2 := schema.Event{
					"event_type": rawString("explore"),
					"ip":         rawString(event.Ip),
					"port":       rawString(event.Port),
					"protocol":   rawString(event.Protocol),
					"plugin":     rawString(plugin.GetName()),
					"summary":    rawString(event.Summary),
				}
				if err := encoder.Encode(ev2); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func nonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func rawString(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

// portMatches reports whether port is in the plugin's declared port list.
func portMatches(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// GetBuiltinPlugins returns the builtin TCP plugins from l9plugins with their
// declared target ports.
func GetBuiltinPlugins() []PluginWithPorts {
	var plugins []PluginWithPorts

	tcpPlugins := l9plugins.GetTcpPlugins()
	for _, p := range tcpPlugins {
		plugins = append(plugins, &portWrapper{ServicePluginInterface: p, ports: defaultPortsForProtocol(p.GetProtocols())})
	}

	return plugins
}

// portWrapper wraps an l9format.ServicePluginInterface with port declarations.
type portWrapper struct {
	l9format.ServicePluginInterface
	ports []int
}

func (p *portWrapper) GetPorts() []int { return p.ports }

// defaultPortsForProtocol returns default ports for a list of protocol names.
func defaultPortsForProtocol(protocols []string) []int {
	portMap := map[string][]int{
		"redis":         {6379},
		"elasticsearch": {9200, 9300},
		"kibana":        {5601},
		"mongodb":       {27017, 27018},
		"mysql":         {3306},
		"kafka":         {9092},
		"couchdb":       {5984},
		"ssh":           {22},
		"http":          {80, 443, 8080, 8443},
		"https":         {443, 8443},
	}

	var ports []int
	seen := make(map[int]bool)
	for _, proto := range protocols {
		for _, p := range portMap[strings.ToLower(proto)] {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	return ports
}
