// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/transform/route"
)

// fakeCatalog serves the route-list read like the catalog: 200 with an ETag, 304 on
// a matching If-None-Match, 404 for a service with no list.
type fakeCatalog struct {
	mu       sync.Mutex
	lists    map[string][]string // app@env → templates; env "" = no env param
	hash     map[string]string
	status   int // when set, every request gets it
	requests []*http.Request
}

func newFakeCatalog() *fakeCatalog {
	return &fakeCatalog{lists: map[string][]string{}, hash: map[string]string{}}
}

func (f *fakeCatalog) set(app, env, hash string, templates ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists[app+"@"+env] = templates
	f.hash[app+"@"+env] = hash
}

func (f *fakeCatalog) remove(app, env string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.lists, app+"@"+env)
}

func (f *fakeCatalog) setStatus(s int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = s
}

func (f *fakeCatalog) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeCatalog) last() *http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

func (f *fakeCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if r.URL.Path != listsPath || r.URL.Query().Get("format") != "templates" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	k := r.URL.Query().Get("app") + "@" + r.URL.Query().Get("env")
	t, ok := f.lists[k]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	etag := `"` + f.hash[k] + `"`
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"hash": f.hash[k], "templates": t})
}

// target records what the client sets, as FileInfo would hold it.
type target struct {
	mu   sync.Mutex
	m    route.Matcher
	sets int
}

func (t *target) SetCatalogRoutes(m route.Matcher) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m = m
	t.sets++
}

func (t *target) matcher() route.Matcher {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m
}

func (t *target) setCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sets
}

func (t *target) find(path string) string {
	if m := t.matcher(); m != nil {
		return m.Find(path)
	}
	return ""
}

type clock struct{ t time.Time }

func newClock() *clock                   { return &clock{t: time.Unix(1_700_000_000, 0)} }
func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func testClient(url string, clk *clock, cfg Config) *Client {
	cfg.URL = url
	c := New(cfg)
	c.now = clk.now
	return c
}

func TestOneListPerServiceSharedByItsProcesses(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("storefront", "stg", "h1", "/api/2.0/product", "/orders/{id}", "/api/1.0/clp")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	c := testClient(srv.URL, newClock(), Config{})

	a, b := &target{}, &target{}
	c.Follow(10, Key{Service: "storefront", Env: "stg"}, a)
	c.Follow(11, Key{Service: "storefront", Env: "stg"}, b)
	c.refreshDue(t.Context())

	assert.Equal(t, 1, cat.count(), "one request per service, not per process")
	assert.Equal(t, 1, c.Services())
	assert.Same(t, a.matcher(), b.matcher(), "processes share one matcher")
	assert.Equal(t, "/api/2.0/product", a.find("/api/2.0/product"))
	assert.Equal(t, "/orders/{id}", a.find("/orders/42"))
	assert.Equal(t, "/api/1.0/clp", b.find("/api/1.0/clp"))
	assert.Empty(t, a.find("/not/in/the/list"), "unlisted paths fall through to the heuristic")

	q := cat.last().URL.Query()
	assert.Equal(t, "storefront", q.Get("app"))
	assert.Equal(t, "stg", q.Get("env"))

	// a process that starts later gets the loaded list at once, with no request
	late := &target{}
	c.Follow(12, Key{Service: "storefront", Env: "stg"}, late)
	assert.Same(t, a.matcher(), late.matcher())
	c.refreshDue(t.Context())
	assert.Equal(t, 1, cat.count())
}

func TestNoEnvLabelAsksForTheEnvIndependentList(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("edge-primary", "", "h1", "/api/1/feed")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	c := testClient(srv.URL, newClock(), Config{})

	tg := &target{}
	c.Follow(1, Key{Service: "edge-primary"}, tg)
	c.refreshDue(t.Context())

	assert.False(t, cat.last().URL.Query().Has("env"))
	assert.Equal(t, "/api/1/feed", tg.find("/api/1/feed"))
}

func TestPodWithoutServiceLabelIsNotFollowed(t *testing.T) {
	c := New(Config{URL: "http://127.0.0.1:1"})
	c.Follow(1, Key{Env: "stg"}, &target{})
	c.Follow(2, Key{Service: "svc"}, nil)
	assert.Equal(t, 0, c.Services())
}

func TestRefreshCostsA304WhenUnchanged(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("svc", "stg", "h1", "/a/{id}")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	clk := newClock()
	c := testClient(srv.URL, clk, Config{Refresh: time.Minute})

	tg := &target{}
	c.Follow(1, Key{Service: "svc", Env: "stg"}, tg)
	c.refreshDue(t.Context())
	require.Equal(t, 1, tg.setCount())

	c.refreshDue(t.Context())
	assert.Equal(t, 1, cat.count(), "not due yet")

	clk.advance(2 * time.Minute)
	c.refreshDue(t.Context())
	assert.Equal(t, 2, cat.count())
	assert.Equal(t, `"h1"`, cat.last().Header.Get("If-None-Match"))
	assert.Equal(t, 1, tg.setCount(), "an unchanged list is not rebuilt")
	assert.Equal(t, "/a/{id}", tg.find("/a/7"))
}

func TestChangedListReplacesTheMatcher(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("svc", "stg", "h1", "/a/{id}")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	clk := newClock()
	c := testClient(srv.URL, clk, Config{Refresh: time.Minute})

	tg := &target{}
	c.Follow(1, Key{Service: "svc", Env: "stg"}, tg)
	c.refreshDue(t.Context())

	cat.set("svc", "stg", "h2", "/a/{id}", "/b")
	clk.advance(2 * time.Minute)
	c.refreshDue(t.Context())
	assert.Equal(t, 2, tg.setCount())
	assert.Equal(t, "/b", tg.find("/b"))
}

func TestServiceWithoutListKeepsTheOtherNamingSteps(t *testing.T) {
	cat := newFakeCatalog()
	srv := httptest.NewServer(cat)
	defer srv.Close()
	clk := newClock()
	c := testClient(srv.URL, clk, Config{Refresh: time.Minute})

	tg := &target{}
	c.Follow(1, Key{Service: "svc", Env: "stg"}, tg)
	c.refreshDue(t.Context())
	assert.Nil(t, tg.matcher())
	assert.Equal(t, 0, tg.setCount())

	// the list shows up later (the service's next build uploads it)
	cat.set("svc", "stg", "h1", "/x")
	clk.advance(2 * time.Minute)
	c.refreshDue(t.Context())
	assert.Equal(t, "/x", tg.find("/x"))

	// and is removed again
	cat.remove("svc", "stg")
	clk.advance(2 * time.Minute)
	c.refreshDue(t.Context())
	assert.Nil(t, tg.matcher())
}

func TestUnreachableCatalogKeepsTheLastList(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("svc", "stg", "h1", "/x")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	clk := newClock()
	c := testClient(srv.URL, clk, Config{Refresh: time.Minute, Retry: 10 * time.Second})

	tg := &target{}
	c.Follow(1, Key{Service: "svc", Env: "stg"}, tg)
	c.refreshDue(t.Context())

	cat.setStatus(http.StatusServiceUnavailable)
	clk.advance(2 * time.Minute)
	next := c.refreshDue(t.Context())
	assert.Equal(t, "/x", tg.find("/x"))
	assert.LessOrEqual(t, next.Sub(clk.now()), 11*time.Second, "a failed request is retried soon")

	cat.setStatus(0)
	clk.advance(15 * time.Second)
	c.refreshDue(t.Context())
	assert.Equal(t, 1, tg.setCount(), "back to 304s")
	assert.Equal(t, "/x", tg.find("/x"))
}

func TestListIsDroppedWithTheLastProcess(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("svc", "stg", "h1", "/x")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	clk := newClock()
	c := testClient(srv.URL, clk, Config{Refresh: time.Minute})

	c.Follow(1, Key{Service: "svc", Env: "stg"}, &target{})
	c.Follow(2, Key{Service: "svc", Env: "stg"}, &target{})
	c.refreshDue(t.Context())

	c.Forget(1)
	assert.Equal(t, 1, c.Services())
	c.Forget(2)
	c.Forget(3) // unknown pid: no-op
	assert.Equal(t, 0, c.Services())

	clk.advance(2 * time.Minute)
	c.refreshDue(t.Context())
	assert.Equal(t, 1, cat.count(), "no refresh for a service that left the node")
}

func TestProcessMovingServiceLeavesTheOldList(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("a", "stg", "h1", "/a")
	cat.set("b", "stg", "h2", "/b")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	c := testClient(srv.URL, newClock(), Config{})

	tg := &target{}
	c.Follow(1, Key{Service: "a", Env: "stg"}, tg)
	c.Follow(1, Key{Service: "b", Env: "stg"}, tg)
	assert.Equal(t, 1, c.Services())
	c.refreshDue(t.Context())
	assert.Equal(t, "/b", tg.find("/b"))
	assert.Empty(t, tg.find("/a"))
}

func TestListsOverTheLimitsAreNotLoaded(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("many", "stg", "h1", "/a", "/b", "/c")
	cat.set("big", "stg", "h2", "/"+strings.Repeat("x", 2000))
	srv := httptest.NewServer(cat)
	defer srv.Close()
	c := testClient(srv.URL, newClock(), Config{MaxRoutes: 2, MaxBytes: 1024})

	many, big := &target{}, &target{}
	c.Follow(1, Key{Service: "many", Env: "stg"}, many)
	c.Follow(2, Key{Service: "big", Env: "stg"}, big)
	c.refreshDue(t.Context())
	assert.Nil(t, many.matcher())
	assert.Nil(t, big.matcher())
}

func TestCatchAllTemplatesAreLeftToTheHeuristic(t *testing.T) {
	assert.Equal(t, []string{"/api/*", "/", "/orders/{id}"},
		usable([]string{"/*", "/**", "/api/*", "", "  ", "relative", "/", "/orders/{id}", "/*/**"}))
	// The same catch-alls in parameter syntax; a template with a literal segment stays.
	assert.Equal(t, []string{"/_next/{*path}", "/api/v1/cache/catalog/:id", "/{id}.json"},
		usable([]string{"/{*path}", "/{*full_path}", "/{id}", "/:id", "/*path", "/{tenant}/{*rest}",
			"/_next/{*path}", "/api/v1/cache/catalog/:id", "/{id}.json"}))

	cat := newFakeCatalog()
	cat.set("svc", "stg", "h1", "/*", "/{*path}", "/health")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	c := testClient(srv.URL, newClock(), Config{})
	tg := &target{}
	c.Follow(1, Key{Service: "svc", Env: "stg"}, tg)
	c.refreshDue(t.Context())
	assert.Equal(t, "/health", tg.find("/health"))
	assert.Empty(t, tg.find("/anything/else"))
}

func TestRunFetchesANewServiceRightAway(t *testing.T) {
	cat := newFakeCatalog()
	cat.set("svc", "stg", "h1", "/x/{id}")
	srv := httptest.NewServer(cat)
	defer srv.Close()
	c := New(Config{URL: srv.URL + "/", Refresh: time.Hour})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	tg := &target{}
	c.Follow(1, Key{Service: "svc", Env: "stg"}, tg)
	require.Eventually(t, func() bool { return tg.find("/x/1") == "/x/{id}" }, 5*time.Second, 10*time.Millisecond)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestJitterStaysWithinTenPercent(t *testing.T) {
	for range 1000 {
		j := jitter(time.Minute)
		assert.GreaterOrEqual(t, j, 54*time.Second)
		assert.LessOrEqual(t, j, 66*time.Second)
	}
}
