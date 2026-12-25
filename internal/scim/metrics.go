package scim

import (
	"strconv"

	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Metrics counts what provisioning clients ask.
type Metrics struct {
	requests *metrics.CounterVec
}

// NewMetrics registers the SCIM metrics on r. Call it once per registry.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{requests: r.NewCounterVec("stowhouse_scim_requests_total",
		"Requests to the SCIM endpoint, by provisioning client (\"\" before one is known), resource (Users, Groups or discovery), "+
			"operation (get, list, create, replace, patch, delete) and HTTP status.", "client", "resource", "operation", "status")}
}

func (m *Metrics) request(client, resource, operation string, status int) {
	if m == nil {
		return
	}
	m.requests.With(client, resource, operation, strconv.Itoa(status)).Inc()
}
