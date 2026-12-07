// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/transform/route"
)

// fakeHosts serves the host read like the catalog: 200 with the host's owner
// or path rules, 404 for a host no source names.
type fakeHosts struct {
	mu       sync.Mutex
	answers  map[string]map[string]any // host@env → answer
	status   int
	requests []*http.Request
}

func newFakeHosts() *fakeHosts { return &fakeHosts{answers: map[string]map[string]any{}} }

func (f *fakeHosts) owner(host, env, owner string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[host+"@"+env] = map[string]any{"env": env, "host": host, "owner": owner}
}

func (f *fakeHosts) rules(host, env, owner string, rules ...map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[host+"@"+env] = map[string]any{"env": env, "host": host, "owner": owner, "rules": rules}
}

func (f *fakeHosts) anyRules(host, env, owner string, rules ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[host+"@"+env] = map[string]any{"env": env, "host": host, "owner": owner, "rules": rules}
}

func (f *fakeHosts) setStatus(s int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = s
}

func (f *fakeHosts) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeHosts) request(i int) *http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[i]
}

func (f *fakeHosts) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	a, ok := f.answers[r.URL.Query().Get("host")+"@"+r.URL.Query().Get("env")]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no source names this host"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(a)
}

func rule(match, path, owner string) map[string]string {
	return map[string]string{"match": match, "path": path, "owner": owner}
}

// methodRule is a rule that applies to requests with method only.
func methodRule(match, path, owner, method string) map[string]string {
	r := rule(match, path, owner)
	r["method"] = method
	return r
}

// hdr is a header condition; value "" leaves the value out.
func hdr(name, op, value string) map[string]string {
	c := map[string]string{"name": name, "op": op}
	if value != "" {
		c["value"] = value
	}
	return c
}

// headerRule is a rule that applies to requests meeting every condition, and
// to requests with method only when method isn't "".
func headerRule(match, path, owner, method string, conds ...map[string]string) map[string]any {
	r := map[string]any{"match": match, "path": path, "owner": owner, "headers": conds}
	if method != "" {
		r["method"] = method
	}
	return r
}

// headers is a request's headers, by lower-case name.
func headers(kv ...string) route.HeaderFunc {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(name string) (string, bool) {
		v, ok := m[name]
		return v, ok
	}
}

func catalogServer(t *testing.T, cat *fakeCatalog, hosts *fakeHosts) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(listsPath, cat)
	mux.Handle(hostsPath, hosts)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// hostTarget records the host lookup the client gives a process, as FileInfo
// would hold it.
type hostTarget struct {
	target
	hmu sync.Mutex
	h   route.HostMatcher
}

func (t *hostTarget) SetCatalogHosts(h route.HostMatcher) {
	t.hmu.Lock()
	defer t.hmu.Unlock()
	t.h = h
}

func (t *hostTarget) hosts() route.HostMatcher {
	t.hmu.Lock()
	defer t.hmu.Unlock()
	return t.h
}

func TestClientSpansAreNamedByTheAppServingTheHost(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("storefront-web", "stg", "h1", "/api/v1/catalog/:id", "/health")
	hosts.owner("storefront-web.stg.example.int", "stg", "storefront-web")
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "gateway", Env: "stg"}, caller)
	h := caller.hosts()
	require.NotNil(t, h)

	assert.Empty(t, h.FindHost("storefront-web.stg.example.int", "GET", "/api/v1/catalog/42", nil),
		"a host seen for the first time keeps the other naming steps while it is looked up")
	assert.Equal(t, 1, c.Hosts())

	c.refreshDue(t.Context())
	require.Equal(t, 1, hosts.count())
	q := hosts.request(0).URL.Query()
	assert.Equal(t, "storefront-web.stg.example.int", q.Get("host"))
	assert.Equal(t, "stg", q.Get("env"), "the caller's env")
	assert.Equal(t, 2, c.Services(), "the caller's list and the host's app's list")

	assert.Equal(t, "/api/v1/catalog/:id", h.FindHost("storefront-web.stg.example.int", "GET", "/api/v1/catalog/42", nil))
	assert.Equal(t, "/api/v1/catalog/:id", h.FindHost("Storefront-Web.STG.Example.int.", "GET", "/api/v1/catalog/7", nil),
		"host names are case-insensitive, and a trailing dot names the same host")
	assert.Equal(t, "/health", h.FindHost("storefront-web.stg.example.int", "GET", "/health", nil))
	assert.Empty(t, h.FindHost("storefront-web.stg.example.int", "GET", "/not/in/the/list", nil))

	// another process of the env calls the same host: no new request
	other := &hostTarget{}
	c.Follow(2, Key{Service: "auth", Env: "stg"}, other)
	assert.Equal(t, "/health", other.hosts().FindHost("storefront-web.stg.example.int", "GET", "/health", nil))
	c.refreshDue(t.Context())
	assert.Equal(t, 1, hosts.count())
}

func TestGatewayHostNamesEachPathByItsApp(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("pages", "stg", "s1", "/{city}/clp/{id}", "/home")
	cat.set("checkout", "stg", "p1", "/mcheckout/clp/{id}", "/mcheckout/cart")
	cat.set("webview", "stg", "w1", "/api/affiliate/links", "/af_invite")
	hosts.rules("gw.stg.example", "stg", "pages",
		rule("exact", "/af_invite", "webview"),
		rule("prefix", "/api/affiliate", "webview"),
		rule("prefix", "/mcheckout", "checkout"),
		rule("regex", "/.*/clp/.*", "pages"))
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()
	h.FindHost("gw.stg.example", "GET", "/home", nil)
	c.refreshDue(t.Context())

	assert.Equal(t, "/af_invite", h.FindHost("gw.stg.example", "GET", "/af_invite", nil), "exact rule")
	assert.Equal(t, "/api/affiliate/links", h.FindHost("gw.stg.example", "GET", "/api/affiliate/links", nil), "prefix rule")
	assert.Equal(t, "/{city}/clp/{id}", h.FindHost("gw.stg.example", "GET", "/mcheckout/clp/9", nil),
		"a regex rule comes before a prefix rule, as the gateway orders them")
	assert.Equal(t, "/mcheckout/cart", h.FindHost("gw.stg.example", "GET", "/mcheckout/cart", nil), "prefix rule")
	assert.Equal(t, "/{city}/clp/{id}", h.FindHost("gw.stg.example", "GET", "/pune/clp/9", nil), "regex rule")
	assert.Equal(t, "/home", h.FindHost("gw.stg.example", "GET", "/home", nil), "no rule: the host's owner")
	assert.Equal(t, 4, c.Services(), "the caller's list and one per app the host names")
}

func TestOwnerForFollowsTheGatewaysOrder(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	hosts.rules("gw.example.com", "stg", "fallback",
		rule("prefix", "/", "root"),
		rule("prefix", "/api", "api"),
		rule("prefix", "/api/v2", "api-v2"),
		rule("exact", "/api/v2/health", "health"),
		rule("regex", "/api/v2/[a-z]+", "api-v2-word"),
		rule("prefix", "/users", "users"),
		rule("prefix", "/users/7/lists", "user-7"),
		methodRule("regex", "/users/[^/]+/lists", "lists-read", "GET"),
		rule("regex", "/files/.+", "files-any"),
		rule("regex", "/files/[0-9]+", "files-num"),
		rule("regex", "/b/.*", "b-star"),
		rule("regex", "/b/.+", "b-plus"),
		rule("prefix", "/admin", "admin"),
		methodRule("prefix", "/admin", "admin-read", "GET"),
		methodRule("prefix", "/lower", "dropped", "get"),
		methodRule("prefix", "/spaced", "dropped", "G T"),
		rule("regex", "(", "unparsable"),
		rule("other", "/x", "unknown-kind"))
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{})
	r := c.fetchHost(t.Context(), hostKey{Host: "gw.example.com", Env: "stg"})
	require.NoError(t, r.err)
	require.Len(t, r.rules, 14,
		"a regex that doesn't compile, an unknown match kind and a method that isn't upper-case letters are left out")
	h := &hostEntry{owner: r.owner, rules: r.rules}

	for _, tc := range []struct {
		method, path, owner, why string
	}{
		{"GET", "/api/v2/health", "health", "an exact rule comes before a regex that matches too"},
		{"GET", "/api/v2/orders", "api-v2-word", "a regex rule comes before the prefix rules"},
		{"GET", "/api/v2/orders/7", "api-v2", "a regex matches the whole path, then the longest prefix"},
		{"GET", "/api/v1/orders", "api", "the longest prefix that matches"},
		{"GET", "/other", "root", "the / prefix takes what nothing longer does"},
		{"GET", "/users/7/lists", "lists-read", "a regex rule comes before a longer prefix"},
		{"POST", "/users/7/lists", "user-7", "a rule for GET only leaves a POST to the longest prefix"},
		{"", "/users/7/lists", "user-7", "an unknown method takes only the rules that name no method"},
		{"GET", "/users/8/lists", "lists-read", "the regex for another id"},
		{"POST", "/users/8/lists", "users", "the shorter prefix when the longer one doesn't match"},
		{"GET", "/files/12", "files-num", "the longest regex first"},
		{"GET", "/files/abc", "files-any", "the shorter regex when the longer one doesn't match"},
		{"GET", "/backup/files/12", "root", "a regex never matches part of a path"},
		{"GET", "/b/x", "b-plus", "regexes of one length go in descending order"},
		{"GET", "/b/", "b-star", "the next regex of that length"},
		{"GET", "/admin/users", "admin-read", "for one prefix, the rule for the request's method first"},
		{"DELETE", "/admin/users", "admin", "then the rule for every method"},
		{"GET", "/lower", "root", "a rule dropped for its method takes nothing"},
	} {
		assert.Equal(t, tc.owner, h.ownerFor(tc.method, tc.path, nil), "%s %s: %s", tc.method, tc.path, tc.why)
	}

	assert.Equal(t, "fallback", (&hostEntry{owner: "fallback"}).ownerFor("GET", "/x", nil),
		"a host without rules sends every path to its owner")
}

func TestHeaderConditionsPickTheRule(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	hosts.anyRules("gw.example.com", "stg", "fallback",
		headerRule("prefix", "/", "site", ""),
		headerRule("prefix", "/", "bot-renderer", "", hdr("user-agent", "contains", "ExampleBot")),
		headerRule("prefix", "/", "eu-bots", "",
			hdr("user-agent", "contains", "ExampleBot"), hdr("x-region", "exact", "eu")),
		headerRule("prefix", "/canary", "canary", "", hdr("x-canary", "present", "")),
		headerRule("prefix", "/canary", "stable", "", hdr("x-canary", "notpresent", "")),
		headerRule("prefix", "/tenants", "tenants", ""),
		headerRule("prefix", "/tenants", "team-tenants", "", hdr("x-tenant", "regex", "team-[0-9]+")),
		headerRule("prefix", "/legacy", "legacy", ""),
		headerRule("prefix", "/legacy", "not-v1", "", hdr("x-version", "notexact", "v1")),
		headerRule("prefix", "/legacy", "no-beta", "", hdr("x-flags", "notcontains", "beta")),
		headerRule("prefix", "/debug", "debug", ""),
		headerRule("prefix", "/debug", "debug-read", "GET", hdr("x-debug", "exact", "1")),
		headerRule("prefix", "/ab", "ab", ""),
		headerRule("prefix", "/ab", "ab-b", "", hdr("x-b", "present", "")),
		headerRule("prefix", "/ab", "ab-a", "", hdr("x-a", "present", "")),
		// each left out for an invalid condition
		headerRule("prefix", "/bad", "upper-name", "", hdr("User-Agent", "present", "")),
		headerRule("prefix", "/bad", "unknown-op", "", hdr("x-a", "startswith", "a")),
		headerRule("prefix", "/bad", "no-value", "", hdr("x-a", "contains", "")),
		headerRule("prefix", "/bad", "value-on-present", "", hdr("x-a", "present", "a")),
		headerRule("prefix", "/bad", "bad-regex", "", hdr("x-a", "regex", "(")))
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{})
	r := c.fetchHost(t.Context(), hostKey{Host: "gw.example.com", Env: "stg"})
	require.NoError(t, r.err)
	require.Len(t, r.rules, 15, "only the rules with an invalid condition are left out")
	h := &hostEntry{owner: r.owner, rules: r.rules}

	bot := "Mozilla/5.0 (compatible; ExampleBot/2.1)"
	for _, tc := range []struct {
		method, path string
		header       route.HeaderFunc
		owner, why   string
	}{
		{"GET", "/home", headers("user-agent", bot), "bot-renderer", "a user-agent the condition names"},
		{"GET", "/home", nil, "site", "no headers seen"},
		{"GET", "/home", headers("user-agent", "curl/8.4.0"), "site", "another user-agent"},
		{"GET", "/home", headers("user-agent", "examplebot"), "site", "contains is case-sensitive"},
		{"GET", "/home", headers("user-agent", bot, "x-region", "eu"), "eu-bots", "the rule with more conditions first"},
		{"GET", "/home", headers("user-agent", bot, "x-region", "us"), "bot-renderer", "then the one with fewer"},
		{"GET", "/canary/a", headers("x-canary", ""), "canary", "present holds for an empty value"},
		{"GET", "/canary/a", nil, "stable", "notpresent holds for a header not seen"},
		{"GET", "/tenants/a", headers("x-tenant", "team-42"), "team-tenants", "a regex matching the whole value"},
		{"GET", "/tenants/a", headers("x-tenant", "team-42x"), "tenants", "a regex never matches part of a value"},
		{"GET", "/tenants/a", headers("x-tenant", "my-team-42"), "tenants", "nor a part at its end"},
		{"GET", "/legacy/a", nil, "legacy", "notexact and notcontains fail for a header not seen"},
		{"GET", "/legacy/a", headers("x-version", "v1"), "legacy", "notexact fails for the value it names"},
		{"GET", "/legacy/a", headers("x-version", "V1"), "not-v1", "notexact is case-sensitive"},
		{"GET", "/legacy/a", headers("x-flags", "alpha,beta"), "legacy", "notcontains fails for a value holding it"},
		{"GET", "/legacy/a", headers("x-flags", "alpha"), "no-beta", "notcontains holds otherwise"},
		{"GET", "/debug/a", headers("x-debug", "1"), "debug-read", "method and header both hold"},
		{"GET", "/debug/a", headers("x-debug", "0"), "debug", "the header doesn't"},
		{"POST", "/debug/a", headers("x-debug", "1"), "debug", "the method doesn't"},
		{"GET", "/ab/a", headers("x-a", "1", "x-b", "1"), "ab-a", "conditions of one count go in canonical order"},
		{"GET", "/ab/a", headers("x-b", "1"), "ab-b", "the next rule when the first doesn't hold"},
	} {
		assert.Equal(t, tc.owner, h.ownerFor(tc.method, tc.path, tc.header), "%s %s: %s", tc.method, tc.path, tc.why)
	}
}

func TestGatewayHostNamesAMethodsPathsByItsApp(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("reader", "stg", "r1", "/v1/user/{user_id}/lists")
	cat.set("writer", "stg", "w1", "/v1/user/{id}/lists", "/v1/user/{id}")
	hosts.rules("gw.example.com", "stg", "writer",
		methodRule("regex", "/v1/user/[^/]+/lists", "reader", "GET"),
		rule("prefix", "/v1/user", "writer"))
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()
	h.FindHost("gw.example.com", "GET", "/", nil)
	c.refreshDue(t.Context())

	assert.Equal(t, "/v1/user/{user_id}/lists", h.FindHost("gw.example.com", "GET", "/v1/user/7/lists", nil), "a GET goes to the app the GET rule names")
	assert.Equal(t, "/v1/user/{id}/lists", h.FindHost("gw.example.com", "POST", "/v1/user/7/lists", nil), "a POST falls through to the prefix rule")
	assert.Equal(t, "/v1/user/{id}", h.FindHost("gw.example.com", "PUT", "/v1/user/7", nil))
	assert.Equal(t, 3, c.Services(), "the caller's list and the lists of both apps the host names")
}

func TestHostsTheCatalogDoesntNameKeepTheOtherNamingSteps(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	clk := newClock()
	c := testClient(catalogServer(t, cat, hosts).URL, clk, Config{Refresh: time.Minute})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()

	assert.Empty(t, h.FindHost("10.1.2.3", "GET", "/a", nil))
	assert.Empty(t, h.FindHost("fd00::1", "GET", "/a", nil))
	assert.Empty(t, h.FindHost("", "GET", "/a", nil))
	assert.Equal(t, 0, c.Hosts(), "IP addresses and empty hosts are never looked up")

	h.FindHost("storage.googleapis.com", "GET", "/b/o", nil)
	c.refreshDue(t.Context())
	assert.Equal(t, 1, hosts.count())
	assert.Empty(t, h.FindHost("storage.googleapis.com", "GET", "/b/o", nil))
	assert.Equal(t, 1, c.Services(), "a host the catalog doesn't name holds no list")

	clk.advance(2 * time.Minute)
	c.refreshDue(t.Context())
	assert.Equal(t, 1, hosts.count(), "a host's answer is kept for several list refreshes")
	clk.advance(2 * time.Minute)
	h.FindHost("storage.googleapis.com", "GET", "/b/o", nil)
	c.refreshDue(t.Context())
	assert.Equal(t, 2, hosts.count())

	// a pod without an env label has no host lookup: the host table is per env
	noEnv := &hostTarget{}
	noEnv.SetCatalogHosts(hostView{c: c, env: "stg"})
	c.Follow(2, Key{Service: "caller"}, noEnv)
	assert.Nil(t, noEnv.hosts())
}

func TestIdleHostIsDroppedWithTheListsOnlyItHeld(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("storefront", "stg", "h1", "/api/v1/catalog/:id")
	cat.set("pow", "stg", "p1", "/api/pow")
	hosts.owner("storefront.stg", "stg", "storefront")
	hosts.owner("pow.stg", "stg", "pow")
	clk := newClock()
	c := testClient(catalogServer(t, cat, hosts).URL, clk, Config{Refresh: time.Minute})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()
	h.FindHost("storefront.stg", "GET", "/", nil)
	h.FindHost("pow.stg", "GET", "/", nil)
	c.refreshDue(t.Context())
	require.Equal(t, 3, c.Services())

	// pow keeps being called; storefront goes quiet
	for i := 0; i < hostIdleFactor; i++ {
		clk.advance(time.Minute)
		assert.Equal(t, "/api/pow", h.FindHost("pow.stg", "GET", "/api/pow", nil))
		c.refreshDue(t.Context())
	}
	clk.advance(time.Second)
	c.refreshDue(t.Context())
	assert.Equal(t, 1, c.Hosts())
	assert.Equal(t, 2, c.Services(), "storefront's list went with its host")
	assert.Equal(t, "/api/pow", h.FindHost("pow.stg", "GET", "/api/pow", nil))
}

func TestHostListIsSharedWithTheServiceRunningOnTheNode(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("storefront", "stg", "h1", "/api/v1/catalog/:id")
	hosts.owner("storefront.stg", "stg", "storefront")
	clk := newClock()
	c := testClient(catalogServer(t, cat, hosts).URL, clk, Config{Refresh: time.Minute})

	server := &target{}
	c.Follow(1, Key{Service: "storefront", Env: "stg"}, server)
	caller := &hostTarget{}
	c.Follow(2, Key{Service: "caller", Env: "stg"}, caller)
	caller.hosts().FindHost("storefront.stg", "GET", "/", nil)
	c.refreshDue(t.Context())

	assert.Equal(t, 2, cat.count(), "storefront's list is fetched once, for its process and the host")
	assert.Same(t, server.matcher(), mustEntry(t, c, Key{Service: "storefront", Env: "stg"}).matcher)

	c.Forget(1)
	assert.Equal(t, "/api/v1/catalog/:id", caller.hosts().FindHost("storefront.stg", "GET", "/api/v1/catalog/3", nil),
		"the list stays while a host holds it")

	clk.advance(time.Duration(hostIdleFactor+1) * time.Minute)
	c.refreshDue(t.Context())
	assert.Equal(t, 1, c.Services(), "and goes when nothing holds it")
}

func TestHostAnswerChangeMovesItsLists(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("old-app", "stg", "o1", "/old")
	cat.set("new-app", "stg", "n1", "/new")
	hosts.owner("svc.stg", "stg", "old-app")
	clk := newClock()
	c := testClient(catalogServer(t, cat, hosts).URL, clk, Config{Refresh: time.Minute})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()
	h.FindHost("svc.stg", "GET", "/", nil)
	c.refreshDue(t.Context())
	assert.Equal(t, "/old", h.FindHost("svc.stg", "GET", "/old", nil))

	hosts.owner("svc.stg", "stg", "new-app")
	clk.advance(time.Duration(hostRefreshFactor+1) * time.Minute)
	assert.Equal(t, "/old", h.FindHost("svc.stg", "GET", "/old", nil))
	c.refreshDue(t.Context())
	assert.Equal(t, "/new", h.FindHost("svc.stg", "GET", "/new", nil))
	assert.Empty(t, h.FindHost("svc.stg", "GET", "/old", nil))
	assert.Equal(t, 2, c.Services(), "the old app's list went")
}

func TestUnreachableHostLookupKeepsTheLastAnswer(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	cat.set("storefront", "stg", "h1", "/api/v1/catalog/:id")
	hosts.owner("storefront.stg", "stg", "storefront")
	clk := newClock()
	c := testClient(catalogServer(t, cat, hosts).URL, clk, Config{Refresh: time.Minute})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()
	h.FindHost("storefront.stg", "GET", "/", nil)
	c.refreshDue(t.Context())

	hosts.setStatus(http.StatusBadGateway)
	clk.advance(time.Duration(hostRefreshFactor+1) * time.Minute)
	assert.Equal(t, "/api/v1/catalog/:id", h.FindHost("storefront.stg", "GET", "/api/v1/catalog/1", nil))
	c.refreshDue(t.Context())
	assert.Equal(t, "/api/v1/catalog/:id", h.FindHost("storefront.stg", "GET", "/api/v1/catalog/1", nil))
	assert.True(t, mustHost(t, c, hostKey{Host: "storefront.stg", Env: "stg"}).failing)

	hosts.setStatus(0)
	clk.advance(time.Minute)
	c.refreshDue(t.Context())
	assert.False(t, mustHost(t, c, hostKey{Host: "storefront.stg", Env: "stg"}).failing)
}

func TestHostsPastTheLimitAreNotFollowed(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{MaxHosts: 2})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	h := caller.hosts()
	h.FindHost("a.stg", "GET", "/", nil)
	h.FindHost("b.stg", "GET", "/", nil)
	h.FindHost("c.stg", "GET", "/", nil)
	assert.Equal(t, 2, c.Hosts())
	assert.True(t, c.hostsAtLimit.Load())
}

func TestGatewayHostHoldsAtMostMaxHostOwnersLists(t *testing.T) {
	cat, hosts := newFakeCatalog(), newFakeHosts()
	var rules []map[string]string
	for i := 0; i < maxHostOwners+5; i++ {
		rules = append(rules, rule("exact", "/p"+string(rune('a'+i)), "app-"+string(rune('a'+i))))
	}
	hosts.rules("gw.stg", "stg", "", rules...)
	c := testClient(catalogServer(t, cat, hosts).URL, newClock(), Config{})

	caller := &hostTarget{}
	c.Follow(1, Key{Service: "caller", Env: "stg"}, caller)
	caller.hosts().FindHost("gw.stg", "GET", "/", nil)
	c.refreshDue(t.Context())
	assert.Equal(t, 1+maxHostOwners, c.Services())
}

func mustEntry(t *testing.T, c *Client, k Key) *entry {
	t.Helper()
	c.mu.RLock()
	defer c.mu.RUnlock()
	e := c.entries[k]
	require.NotNil(t, e)
	return e
}

func mustHost(t *testing.T, c *Client, k hostKey) *hostEntry {
	t.Helper()
	c.mu.RLock()
	defer c.mu.RUnlock()
	h := c.hosts[k]
	require.NotNil(t, h)
	return h
}
