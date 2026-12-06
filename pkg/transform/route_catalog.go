// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform // import "go.opentelemetry.io/obi/pkg/transform"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/internal/transform/route/catalog"
)

const (
	defaultCatalogServiceLabel = "service"
	defaultCatalogEnvLabel     = "env"
)

// RouteCatalogConfig names HTTP spans with the routes each service declares in
// its own code, read from a route catalog service.
//
// Server spans: OBI asks the catalog for the list of every service running on
// this node, keyed by the service and env labels of the service's pods, and
// keeps it only while a process of that service runs here.
//
// Client spans: OBI asks the catalog's host table which app serves each host
// the node's processes call (in the caller's env), and names the request with
// that app's list. Only the hosts called from this node are held, at most
// MaxHosts, and a host no call has gone to for a while is dropped.
//
// A path in the list is named with its route; any other path keeps the next
// naming step (harvested routes, then the `unmatched` action). Lists are
// refreshed in the background, so a new deploy's routes are picked up without
// restarting OBI.
type RouteCatalogConfig struct {
	// URL is the address of the route catalog service. Empty turns the lookup off.
	URL string `yaml:"url" env:"OTEL_EBPF_ROUTES_CATALOG_URL"`
	// ServiceLabel is the pod label holding the service name the catalog knows. Default: service.
	ServiceLabel string `yaml:"service_label" env:"OTEL_EBPF_ROUTES_CATALOG_SERVICE_LABEL"`
	// EnvLabel is the pod label holding the service's environment. Default: env.
	// A pod without it reads the catalog's env-independent list.
	EnvLabel string `yaml:"env_label" env:"OTEL_EBPF_ROUTES_CATALOG_ENV_LABEL"`
	// Refresh is how often each list is checked for changes. An unchanged list costs one 304. Default: 5m.
	Refresh time.Duration `yaml:"refresh" env:"OTEL_EBPF_ROUTES_CATALOG_REFRESH" validate:"gte=0"`
	// Timeout bounds one request to the catalog. Default: 5s.
	Timeout time.Duration `yaml:"timeout" env:"OTEL_EBPF_ROUTES_CATALOG_TIMEOUT" validate:"gte=0"`
	// MaxRoutes bounds one service's list; a longer list isn't loaded. Default: 5000.
	MaxRoutes int `yaml:"max_routes" env:"OTEL_EBPF_ROUTES_CATALOG_MAX_ROUTES" validate:"gte=0"`
	// MaxHosts bounds the hosts whose app is looked up for client spans; calls to
	// more hosts keep the next naming step. Default: 256.
	MaxHosts int `yaml:"max_hosts" env:"OTEL_EBPF_ROUTES_CATALOG_MAX_HOSTS" validate:"gte=0"`
}

// Enabled reports whether a catalog URL is set.
func (c *RouteCatalogConfig) Enabled() bool {
	return c != nil && c.URL != ""
}

func (c *RouteCatalogConfig) labels() (service, env string) {
	service, env = c.ServiceLabel, c.EnvLabel
	if service == "" {
		service = defaultCatalogServiceLabel
	}
	if env == "" {
		env = defaultCatalogEnvLabel
	}
	return service, env
}

func (c *RouteCatalogConfig) client() *catalog.Client {
	return catalog.New(catalog.Config{
		URL:       c.URL,
		Refresh:   c.Refresh,
		Timeout:   c.Timeout,
		MaxRoutes: c.MaxRoutes,
		MaxHosts:  c.MaxHosts,
	})
}
