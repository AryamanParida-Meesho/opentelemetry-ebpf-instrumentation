// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	isync "go.opentelemetry.io/obi/pkg/internal/helpers/sync"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/internal/transform/route"
	"go.opentelemetry.io/obi/pkg/internal/transform/route/clusterurl"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func heuristicRoute(t *testing.T, path string) string {
	t.Helper()
	c, err := clusterurl.NewClusterURLClassifier(clusterurl.DefaultConfig())
	require.NoError(t, err)
	return c.ClusterURL(path)
}

func catalogService() svc.Attrs {
	return svc.Attrs{
		CatalogRouteMatcher:   route.NewMatcher([]string{"/api/2.0/product", "/orders/{id}"}),
		HarvestedRouteMatcher: route.NewMatcher([]string{"/harvested/{id}"}),
	}
}

func runRouter(t *testing.T, cfg *RoutesConfig, spans []request.Span) []request.Span {
	t.Helper()
	input := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	router, err := RoutesProvider(cfg, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	defer input.Close()
	go router(t.Context())
	input.Send(spans)
	return testutil.ReadChannel(t, out, testTimeout)
}

// The service's own routes come first; anything not in its list keeps the
// usual steps: harvested routes, then the heuristic.
func checkCatalogOrder(t *testing.T, cfg *RoutesConfig) {
	withList, withoutList := catalogService(), svc.Attrs{}
	spans := runRouter(t, cfg, []request.Span{
		{Type: request.EventTypeHTTP, Service: withList, Path: "/api/2.0/product"},
		{Type: request.EventTypeHTTP, Service: withList, Path: "/orders/42"},
		{Type: request.EventTypeHTTP, Service: withList, Path: "/harvested/7"},
		{Type: request.EventTypeHTTP, Service: withList, Path: "/api/1.0/clp"},
		{Type: request.EventTypeHTTPClient, Service: withList, Path: "/api/2.0/product"},
		{Type: request.EventTypeHTTP, Service: withoutList, Path: "/api/2.0/product"},
	})
	require.Len(t, spans, 6)
	assert.Equal(t, "/api/2.0/product", spans[0].Route, "in the list: the service's own route")
	assert.Equal(t, "/orders/{id}", spans[1].Route)
	assert.Equal(t, "/harvested/{id}", spans[2].Route, "not in the list: harvested routes next")
	assert.Equal(t, heuristicRoute(t, "/api/1.0/clp"), spans[3].Route, "not in any list: the heuristic")
	assert.Equal(t, heuristicRoute(t, "/api/2.0/product"), spans[4].Route, "client spans aren't named from the caller's list")
	assert.Equal(t, heuristicRoute(t, "/api/2.0/product"), spans[5].Route, "a service without a list keeps the heuristic")
}

func TestCatalogRoutesNameServerSpansFirst(t *testing.T) {
	checkCatalogOrder(t, &RoutesConfig{Unmatch: UnmatchHeuristic})
}

func TestCatalogRoutesNameServerSpansFirstWithDirectionalPolicies(t *testing.T) {
	heuristic := services.RoutePolicy{Unmatch: services.UnmatchHeuristic}
	checkCatalogOrder(t, &RoutesConfig{Directional: &services.DirectionalRoutePolicies{
		Incoming: heuristic,
		Outgoing: heuristic,
	}})
}

// fakeHostMatcher names requests to the hosts it knows with their app's routes.
type fakeHostMatcher map[string]route.Matcher

func (f fakeHostMatcher) FindHost(host, _, path string, _ route.HeaderFunc) string {
	if m := f[host]; m != nil {
		return m.Find(path)
	}
	return ""
}

// recordingHostMatcher keeps what the last lookup was asked.
type recordingHostMatcher struct {
	method, path string
	header       route.HeaderFunc
}

func (r *recordingHostMatcher) FindHost(_, method, path string, header route.HeaderFunc) string {
	r.method, r.path, r.header = method, path, header
	return ""
}

func TestClientSpanLookupCarriesTheRequestsMethodAndHeaders(t *testing.T) {
	rec := &recordingHostMatcher{}
	s := &request.Span{Type: request.EventTypeHTTPClient, Method: "PUT", Path: "/a",
		Statement:      "http" + request.SchemeHostSeparator + "gw.example.com",
		Service:        svc.Attrs{CatalogHostMatcher: rec},
		UserAgent:      "example-client/1.0",
		RequestHeaders: map[string][]string{"X-Tags": {"a", "b"}, "User-Agent": {"from-headers"}}}
	catalogRoute(s)
	assert.Equal(t, "PUT", rec.method)
	assert.Equal(t, "/a", rec.path)
	require.NotNil(t, rec.header)

	ua, ok := rec.header("user-agent")
	assert.True(t, ok)
	assert.Equal(t, "example-client/1.0", ua, "user-agent comes from the span's UserAgent first")
	tags, ok := rec.header("x-tags")
	assert.True(t, ok)
	assert.Equal(t, "a,b", tags, "a kept header, by name case-insensitively, values joined with ','")
	_, ok = rec.header("x-missing")
	assert.False(t, ok)

	s.UserAgent = ""
	ua, ok = rec.header("user-agent")
	assert.True(t, ok)
	assert.Equal(t, "from-headers", ua, "without a UserAgent, the kept user-agent header")
}

// A client span is named with the routes of the app serving the host it went
// to; anything else keeps the usual steps.
func checkCatalogClientSpans(t *testing.T, cfg *RoutesConfig) {
	caller := svc.Attrs{
		// the caller's own list: it says nothing about the paths of the apps it calls
		CatalogRouteMatcher: route.NewMatcher([]string{"/api/v1/catalog/:id"}),
		CatalogHostMatcher: fakeHostMatcher{
			"storefront.stg.example": route.NewMatcher([]string{"/api/v1/catalog/:id", "/health"}),
		},
	}
	toHost := func(hostPort, path string) request.Span {
		return request.Span{Type: request.EventTypeHTTPClient, Service: caller, Path: path,
			Statement: "http" + request.SchemeHostSeparator + hostPort}
	}
	spans := runRouter(t, cfg, []request.Span{
		toHost("storefront.stg.example:8080", "/api/v1/catalog/42"),
		toHost("storefront.stg.example", "/not/listed/7"),
		toHost("other.stg.example", "/api/v1/catalog/42"),
		{Type: request.EventTypeHTTPClient, Service: caller, Path: "/health", RequestAuthority: "storefront.stg.example"},
		{Type: request.EventTypeHTTPClient, Service: svc.Attrs{}, Path: "/api/v1/catalog/42",
			Statement: "http" + request.SchemeHostSeparator + "storefront.stg.example"},
	})
	require.Len(t, spans, 5)
	assert.Equal(t, "/api/v1/catalog/:id", spans[0].Route, "the route of the app serving the host")
	assert.Equal(t, heuristicRoute(t, "/not/listed/7"), spans[1].Route, "a path not in its list keeps the heuristic")
	assert.Equal(t, heuristicRoute(t, "/api/v1/catalog/42"), spans[2].Route,
		"a host with no known app keeps the heuristic, whatever the caller's own list holds")
	assert.Equal(t, "/health", spans[3].Route, "the :authority the caller dialed names the host")
	assert.Equal(t, heuristicRoute(t, "/api/v1/catalog/42"), spans[4].Route, "no host lookup, no catalog name")
}

func TestCatalogNamesClientSpansByTheHostsApp(t *testing.T) {
	checkCatalogClientSpans(t, &RoutesConfig{Unmatch: UnmatchHeuristic})
}

func TestCatalogNamesClientSpansByTheHostsAppWithDirectionalPolicies(t *testing.T) {
	heuristic := services.RoutePolicy{Unmatch: services.UnmatchHeuristic}
	checkCatalogClientSpans(t, &RoutesConfig{Directional: &services.DirectionalRoutePolicies{
		Incoming: heuristic,
		Outgoing: heuristic,
	}})
}

func TestConfiguredPatternsStillComeBeforeTheCatalog(t *testing.T) {
	spans := runRouter(t, &RoutesConfig{Unmatch: UnmatchHeuristic, Patterns: []string{"/orders/:order"}},
		[]request.Span{{Type: request.EventTypeHTTP, Service: catalogService(), Path: "/orders/42"}})
	assert.Equal(t, "/orders/:order", spans[0].Route)
}

func TestRouteCatalogConfigDefaults(t *testing.T) {
	var nilCfg *RouteCatalogConfig
	assert.False(t, nilCfg.Enabled())
	assert.False(t, (&RouteCatalogConfig{}).Enabled())
	assert.True(t, (&RouteCatalogConfig{URL: "http://catalog"}).Enabled())

	s, e := (&RouteCatalogConfig{}).labels()
	assert.Equal(t, "service", s)
	assert.Equal(t, "env", e)
	s, e = (&RouteCatalogConfig{ServiceLabel: "app.kubernetes.io/name", EnvLabel: "stage"}).labels()
	assert.Equal(t, "app.kubernetes.io/name", s)
	assert.Equal(t, "stage", e)

	cloned := (&RoutesConfig{Catalog: RouteCatalogConfig{URL: "http://catalog"}}).Clone()
	assert.Equal(t, "http://catalog", cloned.Catalog.URL)

	md := &procEventMetadataDecorator{}
	WithRouteCatalog(nil)(md)
	assert.Nil(t, md.routeCatalog, "no routes config, no client")
	WithRouteCatalog(&RoutesConfig{})(md)
	assert.Nil(t, md.routeCatalog, "no URL, no client")
}

// The decorator follows each process by its pod's service and env labels, the
// process gets that service's list while it runs, and the list goes with the
// last process.
func TestDecoratorFollowsProcessesByPodLabels(t *testing.T) {
	var requests atomic.Int32
	catalogSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		q := r.URL.Query()
		if r.URL.Path != "/api/v1/route-lists" || q.Get("format") != "templates" ||
			q.Get("app") != "storefront" || q.Get("env") != "stg" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", `"h1"`)
		_ = json.NewEncoder(w).Encode(map[string]any{"hash": "h1", "templates": []string{"/api/2.0/product"}})
	}))
	defer catalogSrv.Close()

	originalInfoForPID := kube.InfoForPID
	originalContainerInfoForPID := containerInfoForPID
	t.Cleanup(func() {
		kube.InfoForPID = originalInfoForPID
		containerInfoForPID = originalContainerInfoForPID
	})
	kube.InfoForPID = func(pid app.PID) (container.Info, error) {
		return container.Info{ContainerID: fmt.Sprintf("container-%d", pid), PIDNamespace: 1000 + uint32(pid)}, nil
	}
	containerInfoForPID = kube.InfoForPID

	inf := &fakeInformer{}
	store := kube.NewStore(inf, nil, nil, imetrics.NoopReporter{})
	pod := func(pid int, labels map[string]string) {
		inf.Notify(&informer.Event{Type: informer.EventType_CREATED, Resource: &informer.ObjectMeta{
			Name: fmt.Sprintf("pod-%d", pid), Namespace: "stg-storefront", Kind: "Pod", Labels: labels,
			Pod: &informer.PodInfo{
				NodeName:   "the-node",
				Uid:        fmt.Sprintf("uid-%d", pid),
				Containers: []*informer.ContainerInfo{{Name: "app", Id: fmt.Sprintf("container-%d", pid)}},
			},
		}})
		store.AddProcess(app.PID(pid))
	}
	pod(12, map[string]string{"service": "storefront", "env": "stg", "app": "stg-storefront"})
	pod(13, map[string]string{"service": "storefront", "env": "stg"})
	pod(14, map[string]string{"app": "no-service-label"})

	inputQueue := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	dec := &procEventMetadataDecorator{
		log:                 slog.With("component", "transform.KubeProcessEventDecoratorProvider"),
		store:               store,
		clusterName:         "the-cluster",
		input:               inputQueue.Subscribe(msg.SubscriberName("transform.KubeProcessEventDecorator")),
		output:              msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10)),
		podEvents:           isync.NewQueue[Event[*informer.ObjectMeta]](),
		podEventsReady:      make(chan struct{}, 1),
		observerDone:        make(chan struct{}),
		subscribeObserver:   store.Subscribe,
		unsubscribeObserver: store.Unsubscribe,
		tracker:             newPidContainerTracker(),
	}
	WithRouteCatalog(&RoutesConfig{Catalog: RouteCatalogConfig{URL: catalogSrv.URL}})(dec)
	require.NotNil(t, dec.routeCatalog)

	outputCh := dec.output.Subscribe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		dec.k8sLoop(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		inputQueue.Close()
		waitForLoop(t, done)
	})

	send := func(pid int, typ exec.ProcessEventType, fi *exec.FileInfo) *exec.FileInfo {
		if fi == nil {
			fi = exec.New(exec.Init{Pid: app.PID(pid), Ns: 1000 + uint32(pid)})
		}
		inputQueue.Send(exec.ProcessEvent{File: fi, Type: typ})
		return testutil.ReadChannel(t, outputCh, timeout).File
	}

	first := send(12, exec.ProcessEventCreated, nil)
	require.Eventually(t, func() bool {
		m := first.ServiceAttrs().CatalogRouteMatcher
		return m != nil && m.Find("/api/2.0/product") == "/api/2.0/product"
	}, timeout, 10*time.Millisecond)

	second := send(13, exec.ProcessEventCreated, nil)
	assert.Same(t, first.ServiceAttrs().CatalogRouteMatcher, second.ServiceAttrs().CatalogRouteMatcher,
		"a second process of the service shares the loaded list")
	assert.Equal(t, int32(1), requests.Load(), "one request for the service")

	unlabelled := send(14, exec.ProcessEventCreated, nil)
	assert.Nil(t, unlabelled.ServiceAttrs().CatalogRouteMatcher)
	assert.Equal(t, 1, dec.routeCatalog.Services(), "a pod without the service label isn't looked up")

	send(12, exec.ProcessEventTerminated, first)
	assert.Equal(t, 1, dec.routeCatalog.Services())
	send(13, exec.ProcessEventTerminated, second)
	assert.Equal(t, 0, dec.routeCatalog.Services(), "the list goes with the last process")
}
