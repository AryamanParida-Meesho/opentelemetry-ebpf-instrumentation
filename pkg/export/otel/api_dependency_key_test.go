// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"math/rand/v2"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func TestAPIDepKey(t *testing.T) {
	httpSpan := func(typ request.EventType, method, path, route string) *request.Span {
		return &request.Span{Type: typ, Method: method, Path: path, Route: route}
	}
	for _, tc := range []struct {
		name string
		span *request.Span
		want string
	}{{
		name: "the route name does not change the key",
		span: httpSpan(request.EventTypeHTTP, "GET", "/orders/8237465", "/orders/{order_id}"),
		want: "GET /orders/*",
	}, {
		name: "a client's heuristic name gives the same key",
		span: httpSpan(request.EventTypeHTTPClient, "GET", "/orders/8237465", "/orders/*"),
		want: "GET /orders/*",
	}, {
		name: "version segments stay",
		span: httpSpan(request.EventTypeHTTPClient, "POST", "/api/2.0/orders", "/api/*/orders"),
		want: "POST /api/2.0/orders",
	}, {
		name: "the query string is dropped",
		span: httpSpan(request.EventTypeHTTPClient, "GET", "/orders/8237465?expand=items", ""),
		want: "GET /orders/*",
	}, {
		name: "a method outside the standard set",
		span: httpSpan(request.EventTypeHTTP, "PURGE", "/cache/8237465", ""),
		want: "HTTP /cache/*",
	}, {
		name: "gRPC span",
		span: &request.Span{Type: request.EventTypeGRPCClient, Path: "/shop.v1.Orders/Get"},
		want: "shop.v1.Orders/Get",
	}, {
		name: "the same gRPC call read as HTTP/2",
		span: httpSpan(request.EventTypeHTTP, "POST", "/shop.v1.Orders/Get", "/shop.v1.Orders/Get"),
		want: "shop.v1.Orders/Get",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, apiDepKey(tc.span))
		})
	}

	redis := &request.Span{Type: request.EventTypeRedisClient, Method: "GET"}
	assert.Equal(t, redis.TraceName(), apiDepKey(redis), "other protocols keep their span name")
}

// The caller names the call with the path heuristic, the callee names it from
// its route list: the names differ, the keys are equal.
func TestAPIDep_MatchKeyOnBothEnds(t *testing.T) {
	caller, calls, _ := newTestTracker()
	call := clientSpan(tid(50), "/orders/8237465", "orders.example", true)
	call.Route = "/orders/*"
	caller.Span(call)
	caller.Span(serverSpan(tid(50), "/checkout"))
	require.Len(t, calls.adds, 1)

	callee, _, _ := newTestTracker()
	entries := callee.entries.(*fakeCounter)
	served := serverSpan(tid(50), "/orders/8237465")
	served.Method = "GET"
	served.Route = "/orders/{order_id}"
	served.Statement = "http" + request.SchemeHostSeparator + "orders.example"
	callee.Span(served)
	require.Len(t, entries.adds, 1)

	assert.Equal(t, "GET /orders/*", calls.adds[0]["dst_api"])
	assert.Equal(t, "GET /orders/{order_id}", entries.adds[0]["entry_api"])
	assert.Equal(t, "GET /orders/*", calls.adds[0]["dst_key"])
	assert.Equal(t, calls.adds[0]["dst_key"], entries.adds[0]["entry_key"])
	assert.Equal(t, calls.adds[0]["server_address"], entries.adds[0]["entry_host"])
}

// The caller's probe reads the request as the app built it; a normalizing proxy
// then cleans the path, and the callee's probe reads the raw, still-encoded
// request line. Key and host still agree on both ends.
func TestAPIDep_MatchKeyAcrossANormalizingProxy(t *testing.T) {
	caller, calls, _ := newTestTracker()
	call := clientSpan(tid(52), "/api/1.0/orders//8237465/./items/a b", "Orders.Example.", true)
	call.Route = "/api/*/orders/*/*/items/*"
	caller.Span(call)
	caller.Span(serverSpan(tid(52), "/checkout"))
	require.Len(t, calls.adds, 1)

	callee, _, _ := newTestTracker()
	entries := callee.entries.(*fakeCounter)
	served := serverSpan(tid(52), "/api/1.0/orders/8237465/items/a%20b")
	served.Method = "GET"
	served.Route = "/api/1.0/orders/{order_id}/items/{name}"
	served.Statement = "http" + request.SchemeHostSeparator + "orders.example:80"
	callee.Span(served)
	require.Len(t, entries.adds, 1)

	assert.Equal(t, "orders.example", calls.adds[0]["server_address"])
	assert.Equal(t, calls.adds[0]["server_address"], entries.adds[0]["entry_host"])
	assert.Equal(t, calls.adds[0]["dst_key"], entries.adds[0]["entry_key"])
}

func TestAPIDepHost(t *testing.T) {
	for in, want := range map[string]string{
		"orders.example":  "orders.example",
		"Orders.Example":  "orders.example",
		"orders.example.": "orders.example",
		"10.0.0.7":        "10.0.0.7",
		"":                "",
	} {
		assert.Equal(t, want, apiDepHost(in), in)
	}
}

// Two versions of one API share a heuristic name but keep their own keys, so
// they stay two rows.
func TestAPIDep_MatchKeyKeepsVersionsApart(t *testing.T) {
	tr, c, _ := newTestTracker()
	v1 := clientSpan(tid(51), "/api/1.0/orders", "orders.example", true)
	v1.Route = "/api/*/orders"
	v2 := clientSpan(tid(51), "/api/2.0/orders", "orders.example", true)
	v2.Route = "/api/*/orders"
	v2.SpanID = sid(10)
	tr.Span(v1)
	tr.Span(v2)
	tr.Span(serverSpan(tid(51), "/checkout"))

	require.Len(t, c.adds, 2)
	keys := map[string]bool{}
	for _, a := range c.adds {
		assert.Equal(t, "GET /api/*/orders", a["dst_api"])
		keys[a["dst_key"]] = true
	}
	assert.Equal(t, map[string]bool{"GET /api/1.0/orders": true, "GET /api/2.0/orders": true}, keys)
}

func TestGRPCFullMethodAgreesWithExpression(t *testing.T) {
	expr := regexp.MustCompile(`^/?([A-Za-z_][\w.]*\.[A-Za-z_]\w*/[A-Za-z_]\w*)$`)
	check := func(path string) {
		t.Helper()
		got, ok := grpcFullMethod(path)
		m := expr.FindStringSubmatch(path)
		if (m != nil) != ok || (ok && got != m[1]) {
			t.Fatalf("path %q: got %q %v, expression %q", path, got, ok, m)
		}
	}
	for _, p := range []string{
		"", "/", "//", "/a.B/c", "a.B/c", "/pkg.v1.Svc/Get", "pkg.v1.Svc/Get", "/pkg.Svc/", "/pkg./m",
		"/.a/m", "/a./m", "/a.1/m", "/a._/m", "/_a._b/_c", "/a.b/c/d", "/a.b/c.d", "/a/b", "/1a.b/c",
		"/a.b/1c", "/a..b/c", "/a.b.c/d0", "//a.b/c", "/a.b/c\n", "/a-b.c/d", "/a.b/ c", "/api/v1/users",
		"/Svc/Method", "/x.Y/Z?q=1", "a.b/c", "/é.b/c", "/a.b/é",
	} {
		check(p)
	}
	alphabet := "aZ_0./-x.é"
	r := rand.New(rand.NewPCG(1, 2))
	for range 200000 {
		b := make([]byte, r.IntN(12))
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		check(string(b))
	}
}
