// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const (
	testOwnIP     = "10.0.0.5"
	testCallerIP  = "10.0.1.9"
	testServerIP  = "10.0.2.3"
	testRemoteIP  = "10.48.7.1"
	testUnknownIP = "192.168.1.1"
)

// fakeLocator places a fixed set of IPs, as the Kubernetes store would.
func fakeLocator(places map[string]apiDepPlace) apiDepLocator {
	return func(ip string) (apiDepPlace, bool) {
		p, ok := places[ip]
		return p, ok
	}
}

func newPlacedTracker(t *testing.T) (*apiDepTracker, *fakeCounter, *fakeCounter) {
	t.Helper()
	tr, c, _ := newTestTracker()
	tr.placer = &apiDepPlacer{
		locate: fakeLocator(map[string]apiDepPlace{
			testOwnIP:    {workload: "orders", zone: "asia-southeast1-a", region: "asia-southeast1"},
			testCallerIP: {workload: "checkout", zone: "asia-southeast1-b", region: "asia-southeast1"},
			testServerIP: {workload: "stock", zone: "asia-southeast1-c", region: "asia-southeast1"},
		}),
		cidrs: parseClusterCIDRs("10.48.0.0/14=gke-demand-prd-ase1a"),
	}
	tr.cluster = "gke-central-prd-ase1a"

	return tr, c, tr.entries.(*fakeCounter)
}

func placedServerSpan(trace byte, peer string) *request.Span {
	s := serverSpan(tid(trace), "/orders")
	s.Host, s.Peer = testOwnIP, peer
	return s
}

func TestAPIDep_EntryNamesCallerAndOwnZone(t *testing.T) {
	tr, _, entries := newPlacedTracker(t)

	tr.Span(placedServerSpan(50, testCallerIP))

	require.Len(t, entries.adds, 1)
	got := entries.adds[0]
	assert.Equal(t, "asia-southeast1-a", got["zone"])
	assert.Equal(t, "asia-southeast1", got["region"])
	assert.Equal(t, "gke-central-prd-ase1a", got["client_cluster"])
	assert.Equal(t, "asia-southeast1-b", got["client_zone"])
	assert.Equal(t, "checkout", got["client_workload"])
}

func TestAPIDep_CallerFromAnotherClusterByCIDR(t *testing.T) {
	tr, _, entries := newPlacedTracker(t)

	tr.Span(placedServerSpan(50, testRemoteIP))
	tr.Span(placedServerSpan(53, testUnknownIP))

	require.Len(t, entries.adds, 2)
	assert.Equal(t, "gke-demand-prd-ase1a", entries.adds[0]["client_cluster"])
	assert.NotContains(t, entries.adds[0], "client_zone", "another cluster's zones are not known here")
	assert.NotContains(t, entries.adds[1], "client_cluster", "an IP no table names stays unplaced")
}

func TestAPIDep_IPDialedServerIsPlaced(t *testing.T) {
	tr, c, _ := newPlacedTracker(t)

	toIP := clientSpan(tid(51), "/stock", testServerIP, true)
	toIP.RequestAuthority = testServerIP // the request named the address as its host
	toIP.Peer = testOwnIP
	tr.Span(toIP)
	toName := clientSpan(tid(51), "/price", "price.prd.meesho.int", true)
	toName.Peer = testOwnIP
	tr.Span(toName)
	tr.Span(placedServerSpan(51, testCallerIP))

	got := byDst(c.adds)
	require.Len(t, got, 2)
	assert.Equal(t, "stock", got["GET /stock"]["server_workload"])
	assert.Equal(t, "asia-southeast1-c", got["GET /stock"]["server_zone"])
	assert.NotContains(t, got["GET /price"], "server_workload", "host names are placed by the flow-builder")
	assert.Equal(t, "asia-southeast1-a", got["GET /price"]["zone"])
}

func TestAPIDep_NoPlacerKeepsLabels(t *testing.T) {
	tr, c, _ := newTestTracker()
	entries := tr.entries.(*fakeCounter)

	call := clientSpan(tid(52), "/stock", testServerIP, true)
	call.RequestAuthority = testServerIP // the request named the address as its host
	tr.Span(call)
	tr.Span(placedServerSpan(52, testCallerIP))

	require.Len(t, c.adds, 1)
	require.Len(t, entries.adds, 1)
	for _, key := range []string{"zone", "region", "server_workload", "server_zone"} {
		assert.NotContains(t, c.adds[0], key)
	}
	for _, key := range []string{"zone", "client_cluster", "client_zone", "client_workload"} {
		assert.NotContains(t, entries.adds[0], key)
	}
}

func TestParseClusterCIDRs(t *testing.T) {
	got := parseClusterCIDRs(" 10.48.0.0/14 = demand ,bad,10.1.0.0/16=,not-a-cidr=x,10.32.1.0/14=dataengg")

	require.Len(t, got, 2)
	assert.Equal(t, apiDepClusterCIDR{prefix: netip.MustParsePrefix("10.48.0.0/14"), cluster: "demand"}, got[0])
	assert.Equal(t, netip.MustParsePrefix("10.32.0.0/14"), got[1].prefix, "host bits are masked")
}

func TestAPIDep_CountersNameTheirInstance(t *testing.T) {
	podA, cA, _ := newTestTracker()
	podB, cB, _ := newTestTracker()
	entriesA, entriesB := podA.entries.(*fakeCounter), podB.entries.(*fakeCounter)

	for tr, pod := range map[*apiDepTracker]string{podA: "svc.pod-a.app", podB: "svc.pod-b.app"} {
		call := clientSpan(tid(60), "/stock", "stock.prd.meesho.int", true)
		call.Service.UID.Instance = pod
		entry := serverSpan(tid(60), "/orders")
		entry.Service.UID.Instance = pod
		tr.Span(call)
		tr.Span(entry)
	}

	require.Len(t, cA.adds, 1)
	require.Len(t, cB.adds, 1)
	assert.Equal(t, "svc.pod-a.app", cA.adds[0]["service.instance.id"])
	assert.Equal(t, "svc.pod-b.app", cB.adds[0]["service.instance.id"],
		"the same labels from two pods are two series, not one overwritten counter")
	assert.Equal(t, "svc.pod-a.app", entriesA.adds[0]["service.instance.id"])
	assert.Equal(t, "svc.pod-b.app", entriesB.adds[0]["service.instance.id"])
}

func TestAPIDep_CountersNameTheirEpoch(t *testing.T) {
	before, cBefore, _ := newTestTracker()
	time.Sleep(time.Microsecond)
	after, cAfter, _ := newTestTracker()

	for _, tr := range []*apiDepTracker{before, after} {
		tr.Span(clientSpan(tid(61), "/stock", "stock.prd.meesho.int", true))
		tr.Span(serverSpan(tid(61), "/orders"))
	}

	require.Len(t, cBefore.adds, 1)
	require.Len(t, cAfter.adds, 1)
	assert.NotEmpty(t, cBefore.adds[0][apiDepEpochLabel])
	assert.NotEqual(t, cBefore.adds[0][apiDepEpochLabel], cAfter.adds[0][apiDepEpochLabel],
		"counters restarted from zero are new series, not a hidden reset of the old ones")
	assert.Equal(t, after.epoch, after.entries.(*fakeCounter).adds[0][apiDepEpochLabel])
}
