// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork: where the two ends of an api_dependency call run.
//
// Each counter carries the zone and region of the instance that emits it.
// api_dependency_entry_total also names the caller (client_cluster,
// client_zone, client_workload): a server span's peer is the caller's pod IP,
// which the cluster-wide Kubernetes store resolves. A peer outside the cluster
// gets its cluster from a pod CIDR table, if one is configured. When a call
// dials an IP instead of a host name, api_dependency_total names the workload
// and zone behind that IP (server_workload, server_zone).

package otel

import (
	"net/netip"
	"os"
	"strings"

	"go.opentelemetry.io/obi/pkg/kube"
)

const (
	zoneLabel   = "topology.kubernetes.io/zone"
	regionLabel = "topology.kubernetes.io/region"
	kindNode    = "Node"

	// apiDepClusterCIDRsEnv maps pod CIDRs of other clusters to their names:
	// "10.32.0.0/14=gke-dataengg-prd-ase1a,10.48.0.0/14=gke-demand-prd-ase1a"
	apiDepClusterCIDRsEnv = "OTEL_EBPF_API_DEPENDENCY_CLUSTER_CIDRS"
)

// apiDepPlace is where an IP runs.
type apiDepPlace struct {
	cluster  string
	workload string
	zone     string
	region   string
}

// apiDepLocator returns the workload and node of an IP in this cluster.
type apiDepLocator func(ip string) (apiDepPlace, bool)

// apiDepClusterCIDR names the cluster that owns a pod CIDR.
type apiDepClusterCIDR struct {
	prefix  netip.Prefix
	cluster string
}

// apiDepPlacer resolves IPs to places: this cluster through the locator,
// other clusters through their pod CIDRs.
type apiDepPlacer struct {
	locate apiDepLocator
	cidrs  []apiDepClusterCIDR
}

// place returns where ip runs, as far as it is known. ownCluster names this
// cluster for IPs the locator resolves.
func (p *apiDepPlacer) place(ip, ownCluster string) apiDepPlace {
	if p == nil || ip == "" {
		return apiDepPlace{}
	}
	if p.locate != nil {
		if place, ok := p.locate(ip); ok {
			place.cluster = ownCluster
			return place
		}
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return apiDepPlace{}
	}
	for _, c := range p.cidrs {
		if c.prefix.Contains(addr) {
			return apiDepPlace{cluster: c.cluster}
		}
	}

	return apiDepPlace{}
}

// kubeAPIDepLocator resolves pod, Service and node IPs through the store.
// Pods take their owner's service name (the name their own Beyla reports)
// and their node's zone; nodes (host-network pods) take their own zone.
func kubeAPIDepLocator(store *kube.Store) apiDepLocator {
	return func(ip string) (apiDepPlace, bool) {
		om := store.ObjectMetaByIP(ip)
		if om == nil || om.Meta == nil {
			return apiDepPlace{}, false
		}

		if om.Meta.Kind == kindNode {
			return apiDepPlace{
				workload: om.Meta.Name,
				zone:     om.Meta.Labels[zoneLabel],
				region:   om.Meta.Labels[regionLabel],
			}, true
		}

		name, _, _ := store.ServiceNameNamespaceForIP(ip)
		place := apiDepPlace{workload: name}
		if pod := om.Meta.Pod; pod != nil && pod.HostIp != "" {
			if node := store.ObjectMetaByIP(pod.HostIp); node != nil && node.Meta != nil {
				place.zone = node.Meta.Labels[zoneLabel]
				place.region = node.Meta.Labels[regionLabel]
			}
		}

		return place, true
	}
}

// parseClusterCIDRs reads "cidr=cluster,..." and skips malformed entries.
func parseClusterCIDRs(value string) []apiDepClusterCIDR {
	var cidrs []apiDepClusterCIDR
	for _, item := range strings.Split(value, ",") {
		cidr, cluster, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok || cluster == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			continue
		}
		cidrs = append(cidrs, apiDepClusterCIDR{prefix: prefix.Masked(), cluster: strings.TrimSpace(cluster)})
	}

	return cidrs
}

// newAPIDepPlacer builds the placer from the Kubernetes store (nil outside
// Kubernetes) and the pod CIDR table in the environment.
func newAPIDepPlacer(store *kube.Store) *apiDepPlacer {
	p := &apiDepPlacer{cidrs: parseClusterCIDRs(os.Getenv(apiDepClusterCIDRsEnv))}
	if store != nil {
		p.locate = kubeAPIDepLocator(store)
	}

	return p
}

// isIPAddress says whether a server address is an IP rather than a host name.
func isIPAddress(addr string) bool {
	// An address without a colon is IPv4: digits and dots only. A host name
	// is told apart here, without the error ParseAddr would build for it.
	if strings.IndexByte(addr, ':') < 0 {
		for i := 0; i < len(addr); i++ {
			if c := addr[i]; c != '.' && (c < '0' || c > '9') {
				return false
			}
		}
	}
	_, err := netip.ParseAddr(addr)
	return err == nil
}
