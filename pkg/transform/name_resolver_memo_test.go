// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

// A batch resolves each span as resolving it alone would.
func TestBatchResolvesAsEachSpanAlone(t *testing.T) {
	inf := &fakeInformer{}
	store := kube.NewStore(inf, kube.ResourceLabels{}, nil, imetrics.NoopReporter{})
	inf.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{Name: "pod1", Kind: "Pod", Ips: []string{"10.0.0.1"}}})
	inf.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{Name: "pod2", Namespace: "something", Kind: "Pod", Ips: []string{"10.0.0.2"}}})

	ips := []string{"10.0.0.1", "10.0.0.2", "10.0.0.9", "127.0.0.1", "", "not-an-ip", "10.0.0.1"}
	services := []svc.Attrs{
		{UID: svc.UID{Name: "a", Namespace: ""}},
		{UID: svc.UID{Name: "b", Namespace: "ns9"}},
		{UID: svc.UID{Name: "c", Namespace: "other"}, Metadata: map[attr.Name]string{attr.K8sNamespaceName: "ns9"}},
	}
	var spans []request.Span
	for i := 0; i < 60; i++ {
		typ := request.EventTypeHTTPClient
		if i%2 == 1 {
			typ = request.EventTypeHTTP
		}
		spans = append(spans, request.Span{
			Type:    typ,
			Peer:    ips[i%len(ips)],
			Host:    ips[(i/2)%len(ips)],
			Service: services[i%len(services)],
		})
	}

	for _, sources := range [][]Source{{SourceK8s}, {SourceK8s, SourceDNS}, {SourceDNS}} {
		newResolver := func() *NameResolver {
			nr := &NameResolver{
				store:   store,
				cache:   expirable.NewLRU[string, string](100, nil, 5*time.Hour),
				logger:  nrlog(),
				sources: resolverSources(sources),
			}
			// answers for the DNS source, so no lookup leaves the test
			for _, ip := range ips {
				nr.cache.Add(ip, ip)
			}
			nr.cache.Add("10.0.0.9", "svc9.ns9.svc.cluster.local")
			return nr
		}

		alone := newResolver()
		want := make([]request.Span, len(spans))
		for i := range spans {
			want[i] = spans[i]
			alone.resolveNames(&want[i])
		}

		batched := newResolver()
		got := make([]request.Span, len(spans))
		copy(got, spans)
		var memo resolveMemo
		batched.memo = &memo
		for i := range got {
			batched.resolveNames(&got[i])
		}
		batched.memo = nil

		require.Equal(t, want, got, "sources %v", sources)
	}
}
