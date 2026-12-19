// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	trace2 "go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const proxyTestPID app.PID = 42

// runningAs makes every process the tracker asks about run program.
func runningAs(t *testing.T, program string) {
	previous := apiDepProgram
	apiDepProgram = func(app.PID) string { return program }
	t.Cleanup(func() { apiDepProgram = previous })
}

func inProcess(s *request.Span) *request.Span {
	s.Service.ProcPID = proxyTestPID
	return s
}

// received is a request the proxy received: an entry span with its own id.
func received(t trace2.TraceID, method, path string, id byte) *request.Span {
	return inProcess(&request.Span{
		Type:    request.EventTypeHTTP,
		Method:  method,
		Path:    path,
		Route:   path,
		TraceID: t,
		SpanID:  sid(id),
	})
}

// forwarded is a call the proxy made, whose parent the kernel took from the
// thread: the request with span id parent in trace t.
func forwarded(t trace2.TraceID, method, path string, parent byte) *request.Span {
	return inProcess(&request.Span{
		Type:         request.EventTypeHTTPClient,
		Method:       method,
		Path:         path,
		Route:        path,
		TraceID:      t,
		SpanID:       sid(90),
		ParentSpanID: sid(parent),
		Host:         "upstream",
	})
}

func extProc(t trace2.TraceID, parent byte) *request.Span {
	return inProcess(&request.Span{
		Type:         request.EventTypeGRPCClient,
		Path:         "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
		Route:        "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
		TraceID:      t,
		SpanID:       sid(91),
		ParentSpanID: sid(parent),
		Host:         "front-filter",
	})
}

func TestAPIDepProxy_ForwardOfAnotherKindJoinsItsOwnKind(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(received(tid(2), "GET", "/api/3.0/product/dynamic", 8))
	// the thread last read the catalogs request, but this is the product one
	tr.Span(forwarded(tid(1), "GET", "/api/3.0/product/dynamic", 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "GET /api/3.0/product/dynamic", c.adds[0]["entry_api"])
	assert.Equal(t, "GET /api/3.0/product/dynamic", c.adds[0]["dst_api"])
	assert.Equal(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_ForwardOfTheThreadsKindKeepsItsParent(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(forwarded(tid(1), "POST", "/api/3.0/catalogs", 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /api/3.0/catalogs", c.adds[0]["entry_api"])
	assert.Equal(t, "span", c.adds[0]["join"])
}

func TestAPIDepProxy_ParentFromTheWireIsKept(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	// a route that rewrites the path: the wire's trace context names the request
	tr.Span(received(tid(1), "POST", "/api/1.0/anonymous/notifications/pull", 7))
	call := forwarded(tid(1), "POST", "/api/1.0/notifications/pull", 7)
	call.ParentFromWire = true
	tr.Span(call)
	assert.Empty(t, c.adds, "waits apiDepSettle for a request of its kind in its trace")
	tr.sweep(testClock.Add(apiDepSettle))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /api/1.0/anonymous/notifications/pull", c.adds[0]["entry_api"])
	assert.Equal(t, "span", c.adds[0]["join"])
	assert.Empty(t, tr.wireWaiting)
}

func TestAPIDepProxy_OwnCallsKeepTheirParent(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(extProc(tid(1), 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /api/3.0/catalogs", c.adds[0]["entry_api"])
	assert.Equal(t, "envoy.service.ext_proc.v3.ExternalProcessor/Process", c.adds[0]["dst_key"])
	assert.Equal(t, "span", c.adds[0]["join"])
}

func TestAPIDepProxy_ForwardWaitsForARequestOfItsKind(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	// the forward completes before the request it forwards
	tr.Span(forwarded(tid(1), "GET", "/api/1.0/cart/minview", 7))
	assert.Empty(t, c.adds, "never counted under the thread's request")

	tr.Span(received(tid(2), "GET", "/api/1.0/cart/minview", 8))
	tr.sweep(testClock.Add(apiDepSweepInterval))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "GET /api/1.0/cart/minview", c.adds[0]["entry_api"])
	assert.Equal(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_ForwardOfAnUnseenKindIsNotCounted(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(forwarded(tid(1), "GET", "/health", 7))
	tr.sweep(testClock.Add(apiDepMaxWait))

	assert.Empty(t, c.adds)
	assert.Empty(t, tr.proxyWaiting, "a forward stops waiting after apiDepMaxWait")
}

func TestAPIDepProxy_KindsAreForgottenAfterMaxWait(t *testing.T) {
	runningAs(t, "envoy")
	tr, _, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	require.Len(t, tr.recent, 1)

	tr.sweep(testClock.Add(apiDepMaxWait + time.Second))
	assert.Empty(t, tr.recent)
}

func TestAPIDepProxy_OtherProgramsKeepTheThreadsParent(t *testing.T) {
	runningAs(t, "java")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(received(tid(2), "GET", "/api/3.0/product/dynamic", 8))
	tr.Span(forwarded(tid(1), "GET", "/api/3.0/product/dynamic", 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /api/3.0/catalogs", c.adds[0]["entry_api"])
	assert.Equal(t, "span", c.adds[0]["join"])
	assert.Empty(t, tr.recent, "only a proxy remembers request kinds")
}

func TestAPIDepProxy_GuessedTraceJoinIsCheckedToo(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	// the thread's request had ended, so the kernel kept its trace but no parent
	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(received(tid(2), "GET", "/api/5.0/for-you", 8))
	call := forwarded(tid(1), "GET", "/api/5.0/for-you", 7)
	call.ParentSpanID = trace2.SpanID{}
	tr.Span(call)
	flush(tr)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "GET /api/5.0/for-you", c.adds[0]["entry_api"])
	assert.Equal(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_KindPrefersTheForwardsHost(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	health := func(id byte, host, route string) *request.Span {
		s := received(tidN(int(id)), "GET", "/health", id)
		s.RequestAuthority, s.Route = host, route
		return s
	}
	tr.Span(health(10, "billing", "/health/billing"))
	tr.Span(health(11, "upstream", "/health/upstream"))
	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(forwarded(tid(1), "GET", "/health", 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "upstream", c.adds[0]["entry_host"])
	assert.Equal(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_HostsThatNameAKindDifferentlyLeaveItUnjoined(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	health := func(id byte, host, route string) *request.Span {
		s := received(tidN(int(id)), "GET", "/health", id)
		s.RequestAuthority, s.Route = host, route
		return s
	}
	tr.Span(health(10, "billing", "/billing-health"))
	tr.Span(health(11, "orders", "/orders-health"))
	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(forwarded(tid(1), "GET", "/health", 7))
	flush(tr)

	assert.Empty(t, c.adds, "never counted under another API")
}

// forwardedTo is a forward sent on with the request's own host.
func forwardedTo(t trace2.TraceID, method, path, host string, parent byte) *request.Span {
	s := forwarded(t, method, path, parent)
	s.Host = host
	return s
}

// receivedAt is a request the proxy received for host.
func receivedAt(t trace2.TraceID, method, path, host string, id byte) *request.Span {
	s := received(t, method, path, id)
	s.RequestAuthority = host
	return s
}

func TestAPIDepProxy_ForwardOfItsKindJoinsItsOwnHost(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(receivedAt(tidN(20), "GET", "/api/5.0/for-you", "app.example", 20))
	tr.Span(receivedAt(tid(1), "GET", "/api/5.0/for-you", "web.example", 7))
	tr.Span(forwardedTo(tid(1), "GET", "/api/5.0/for-you", "app.example", 7))
	flush(tr)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "app.example", c.adds[0]["entry_host"])
	assert.Equal(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_ForwardOfItsKindAndHostKeepsItsParent(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(receivedAt(tidN(20), "GET", "/api/5.0/for-you", "app.example", 20))
	tr.Span(receivedAt(tid(1), "GET", "/api/5.0/for-you", "web.example", 7))
	tr.Span(forwardedTo(tid(1), "GET", "/api/5.0/for-you", "web.example", 7))
	flush(tr)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "web.example", c.adds[0]["entry_host"])
	assert.NotEqual(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_ForwardToARewrittenHostKeepsItsParent(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(receivedAt(tidN(20), "GET", "/h/1", "app.example", 20))
	tr.Span(receivedAt(tid(1), "GET", "/h/2", "web.example", 7))
	tr.Span(forwardedTo(tid(1), "GET", "/h/2", "inner.example", 7))
	flush(tr)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "web.example", c.adds[0]["entry_host"], "no request was sent to the rewritten host")
	assert.NotEqual(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_HostFromTheWireIsKept(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(receivedAt(tidN(20), "GET", "/api/5.0/for-you", "app.example", 20))
	tr.Span(receivedAt(tid(1), "GET", "/api/5.0/for-you", "web.example", 7))
	call := forwardedTo(tid(1), "GET", "/api/5.0/for-you", "app.example", 7)
	call.ParentFromWire = true
	tr.Span(call)
	flush(tr)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "web.example", c.adds[0]["entry_host"])
}

// screenCall is a forward whose wire trace context (one trace for every call
// of an app screen) named the request with span id parent.
func screenCall(method, path string, parent byte) *request.Span {
	s := forwarded(tid(1), method, path, parent)
	s.ParentFromWire = true
	return s
}

func TestAPIDepProxy_WireTraceOfAScreenJoinsItsOwnKind(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(received(tid(1), "POST", "/api/1.0/catalogs/recommendations", 8))
	tr.Span(screenCall("POST", "/api/1.0/catalogs/recommendations", 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "POST /api/1.0/catalogs/recommendations", c.adds[0]["entry_api"])
	assert.Equal(t, "key", c.adds[0]["join"])
}

func TestAPIDepProxy_WireTraceWaitsForItsOwnKind(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	// the forward completes before the request it forwards
	tr.Span(screenCall("GET", "/api/3.0/product/dynamic", 7))
	assert.Empty(t, c.adds, "never counted under the screen's other request")

	tr.Span(received(tid(1), "GET", "/api/3.0/product/dynamic", 8))
	tr.sweep(testClock.Add(apiDepSweepInterval))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "GET /api/3.0/product/dynamic", c.adds[0]["entry_api"])
	assert.Equal(t, "key", c.adds[0]["join"])
	assert.Empty(t, tr.wireWaiting)
}

func TestAPIDepProxy_WireTraceOfItsOwnKindKeepsItsParent(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(received(tid(1), "POST", "/api/3.0/catalogs", 7))
	tr.Span(screenCall("POST", "/api/3.0/catalogs", 7))

	require.Len(t, c.adds, 1)
	assert.Equal(t, "span", c.adds[0]["join"])
	assert.Empty(t, tr.wireWaiting)
}

func TestAPIDepProxy_WireTracePrefersTheForwardsHost(t *testing.T) {
	runningAs(t, "envoy")
	tr, c, _ := newTestTracker()

	tr.Span(receivedAt(tid(1), "POST", "/api/3.0/catalogs", "app.example", 7))
	tr.Span(receivedAt(tid(1), "GET", "/api/5.0/for-you", "web.example", 8))
	tr.Span(receivedAt(tid(1), "GET", "/api/5.0/for-you", "app.example", 9))
	call := screenCall("GET", "/api/5.0/for-you", 7)
	call.Host = "app.example"
	tr.Span(call)

	require.Len(t, c.adds, 1)
	assert.Equal(t, "app.example", c.adds[0]["entry_host"])
	assert.Equal(t, "key", c.adds[0]["join"])
}
