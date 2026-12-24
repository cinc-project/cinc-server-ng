// Package all lists the storage connectors built into the server. Adding one is
// a line here.
package all

import (
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/internal/store/memory"
	"github.com/cinc-project/cinc-server-ng/internal/store/sqlite"
)

// Connectors returns every connector, the default first.
func Connectors() []connector.Connector {
	return []connector.Connector{memory.Connector, sqlite.Connector}
}

// Find returns the connector called name.
func Find(name string) (connector.Connector, bool) {
	for _, c := range Connectors() {
		if c.Name == name {
			return c, true
		}
	}
	return connector.Connector{}, false
}
