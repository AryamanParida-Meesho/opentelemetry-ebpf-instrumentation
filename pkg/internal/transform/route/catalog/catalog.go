// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package catalog names HTTP server spans with the routes a service declares in
// its own code, read from a route catalog service.
//
// Each process is followed by its pod's service and env labels. All processes
// of one service on the node share one list and one matcher, and the list is
// dropped when the last of them exits, so memory holds only the services
// running on this node. Lists are refreshed in the background with
// If-None-Match, so an unchanged list costs one 304. A service with no list, or
// a catalog that can't be reached, leaves the span to the next naming step
// (harvested routes, then the heuristic).
package catalog // import "go.opentelemetry.io/obi/pkg/internal/transform/route/catalog"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/transform/route"
)

const (
	DefaultRefresh   = 5 * time.Minute
	DefaultRetry     = 30 * time.Second
	DefaultTimeout   = 5 * time.Second
	DefaultMaxRoutes = 5000
	DefaultMaxBytes  = 4 << 20

	// listsPath is the catalog's route-list read. GET with app, env and
	// format=templates answers {templates} with an ETag, 304 on a matching
	// If-None-Match, and 404 when the app has no list.
	listsPath = "/api/v1/route-lists"

	// minWait keeps the refresh loop from spinning when lists fall due together.
	minWait = 100 * time.Millisecond
)

// Target receives a service's route matcher. A nil matcher means the service
// has no list, so its spans keep the other naming steps.
type Target interface {
	SetCatalogRoutes(route.Matcher)
}

// Key is one list in the catalog: a service and its environment, as the pod
// labels give them. An empty Env asks for the service's env-independent list.
type Key struct {
	Service string
	Env     string
}

// Config of the catalog client. Zero values take the defaults above.
type Config struct {
	// URL of the route catalog service, e.g. http://route-catalog.example
	URL string
	// Refresh is how often a loaded list is checked for changes.
	Refresh time.Duration
	// Retry is how soon a failed request is tried again.
	Retry time.Duration
	// Timeout bounds one request.
	Timeout time.Duration
	// MaxRoutes bounds one list. A longer list isn't loaded, which caps the
	// memory one service can take.
	MaxRoutes int
	// MaxBytes bounds one response body.
	MaxBytes int64
}

func (c Config) withDefaults() Config {
	if c.Refresh <= 0 {
		c.Refresh = DefaultRefresh
	}
	if c.Retry <= 0 {
		c.Retry = DefaultRetry
	}
	if c.Retry > c.Refresh {
		c.Retry = c.Refresh
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxRoutes <= 0 {
		c.MaxRoutes = DefaultMaxRoutes
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = DefaultMaxBytes
	}
	c.URL = strings.TrimRight(c.URL, "/")
	return c
}

// Client follows processes by service and keeps one route list per service
// running on this node.
type Client struct {
	cfg Config
	hc  *http.Client
	log *slog.Logger
	now func() time.Time

	mu      sync.Mutex
	entries map[Key]*entry
	pids    map[app.PID]Key
	wake    chan struct{}
}

type entry struct {
	targets map[app.PID]Target
	// matcher is shared by every process of the service; nil when there's no list.
	matcher route.Matcher
	routes  int
	etag    string
	due     time.Time
	failing bool
}

func New(cfg Config) *Client {
	cfg = cfg.withDefaults()
	return &Client{
		cfg:     cfg,
		hc:      &http.Client{Timeout: cfg.Timeout},
		log:     slog.With("component", "routes.Catalog"),
		now:     time.Now,
		entries: map[Key]*entry{},
		pids:    map[app.PID]Key{},
		wake:    make(chan struct{}, 1),
	}
}

// Follow attaches a process to its service's list. The process gets the list
// at once if it's already loaded; a service seen for the first time is fetched
// by Run right away.
func (c *Client) Follow(pid app.PID, key Key, t Target) {
	if key.Service == "" || t == nil {
		return
	}
	c.mu.Lock()
	if old, ok := c.pids[pid]; ok && old != key {
		c.dropLocked(pid, old)
	}
	e := c.entries[key]
	first := e == nil
	if first {
		e = &entry{targets: map[app.PID]Target{}, due: c.now()}
		c.entries[key] = e
	}
	e.targets[pid] = t
	c.pids[pid] = key
	if e.matcher != nil {
		t.SetCatalogRoutes(e.matcher)
	}
	c.mu.Unlock()
	if first {
		c.signal()
	}
}

// Forget detaches an exited process. The list goes with the last process of
// its service.
func (c *Client) Forget(pid app.PID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if key, ok := c.pids[pid]; ok {
		c.dropLocked(pid, key)
	}
}

func (c *Client) dropLocked(pid app.PID, key Key) {
	delete(c.pids, pid)
	if e := c.entries[key]; e != nil {
		delete(e.targets, pid)
		if len(e.targets) == 0 {
			delete(c.entries, key)
		}
	}
}

// Services is the number of lists held (one per service on this node).
func (c *Client) Services() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *Client) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Run fetches and refreshes lists until ctx is done.
func (c *Client) Run(ctx context.Context) {
	c.log.Info("reading service routes from the route catalog", "url", c.cfg.URL, "refresh", c.cfg.Refresh)
	for {
		wait := c.refreshDue(ctx).Sub(c.now())
		if wait < minWait {
			wait = minWait
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-c.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

type pending struct {
	key  Key
	etag string
}

// refreshDue fetches every list that is due, one at a time, and returns when
// the next one falls due.
func (c *Client) refreshDue(ctx context.Context) time.Time {
	now := c.now()
	next := now.Add(c.cfg.Refresh)
	var due []pending
	c.mu.Lock()
	for k, e := range c.entries {
		if e.due.After(now) {
			if e.due.Before(next) {
				next = e.due
			}
			continue
		}
		due = append(due, pending{key: k, etag: e.etag})
	}
	c.mu.Unlock()

	for _, p := range due {
		if ctx.Err() != nil {
			break
		}
		if when := c.apply(p.key, c.fetch(ctx, p.key, p.etag)); when.Before(next) {
			next = when
		}
	}
	return next
}

type result struct {
	status  int
	matcher route.Matcher
	routes  int
	etag    string
	err     error
}

var errTooLarge = errors.New("response over the size limit")

func (c *Client) fetch(ctx context.Context, key Key, etag string) result {
	q := url.Values{"app": {key.Service}, "format": {"templates"}}
	if key.Env != "" {
		q.Set("env", key.Env)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+listsPath+"?"+q.Encode(), nil)
	if err != nil {
		return result{err: err}
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return result{err: err}
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return result{status: resp.StatusCode}
	case http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return result{status: resp.StatusCode}
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return result{err: fmt.Errorf("status %d", resp.StatusCode)}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.cfg.MaxBytes+1))
	if err != nil {
		return result{err: err}
	}
	if int64(len(body)) > c.cfg.MaxBytes {
		return result{err: errTooLarge}
	}
	var list struct {
		Templates []string `json:"templates"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&list); err != nil {
		return result{err: fmt.Errorf("decoding list: %w", err)}
	}
	templates := usable(list.Templates)
	if len(templates) > c.cfg.MaxRoutes {
		return result{err: fmt.Errorf("%d routes, over the limit of %d", len(templates), c.cfg.MaxRoutes)}
	}
	r := result{status: http.StatusOK, routes: len(templates), etag: resp.Header.Get("ETag")}
	if len(templates) > 0 {
		r.matcher = route.NewMatcher(templates)
	}
	return r
}

// usable keeps the templates that name something. A template made only of
// wildcards and parameters ("/*", "/**", "/{*path}", "/{id}", "/:id") matches
// every path of its depth, so the heuristic would never name the paths no other
// route covers; such templates are left out.
func usable(templates []string) []string {
	out := templates[:0:0]
	for _, t := range templates {
		t = strings.TrimSpace(t)
		if t == "" || !strings.HasPrefix(t, "/") || onlyWildcards(t) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func onlyWildcards(t string) bool {
	segs := 0
	for _, s := range strings.Split(t, "/") {
		if s == "" {
			continue
		}
		segs++
		if !wildcardSegment(s) {
			return false
		}
	}
	return segs > 0
}

// wildcardSegment reports whether one path segment matches any value: a
// wildcard ("*", "**", "*rest") or a parameter (":id", "{id}", "{*path}").
func wildcardSegment(s string) bool {
	switch {
	case strings.HasPrefix(s, "*"), strings.HasPrefix(s, ":"):
		return true
	case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}"):
		return true
	}
	return false
}

// apply stores a fetch result and returns when the list is next due.
func (c *Client) apply(key Key, r result) time.Time {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		// every process of the service exited while the request ran
		return now.Add(c.cfg.Refresh)
	}
	if r.err != nil {
		e.due = now.Add(jitter(c.cfg.Retry))
		if !e.failing {
			e.failing = true
			c.log.Warn("can't read service routes; keeping the last list",
				"service", key.Service, "env", key.Env, "routes", e.routes, "error", r.err)
		}
		return e.due
	}
	if e.failing {
		e.failing = false
		c.log.Info("route catalog reachable again", "service", key.Service, "env", key.Env)
	}
	e.due = now.Add(jitter(c.cfg.Refresh))
	switch r.status {
	case http.StatusNotModified:
		return e.due
	case http.StatusNotFound:
		if e.matcher == nil {
			return e.due
		}
		e.matcher, e.routes, e.etag = nil, 0, ""
		c.log.Info("service has no route list now; naming by the next step", "service", key.Service, "env", key.Env)
	default:
		e.matcher, e.routes, e.etag = r.matcher, r.routes, r.etag
		c.log.Debug("loaded service routes", "service", key.Service, "env", key.Env, "routes", r.routes)
	}
	for _, t := range e.targets {
		t.SetCatalogRoutes(e.matcher)
	}
	return e.due
}

// jitter spreads refreshes of many services over ±10% of d.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d - d/10 + time.Duration(rand.Int64N(int64(d)/5+1))
}
