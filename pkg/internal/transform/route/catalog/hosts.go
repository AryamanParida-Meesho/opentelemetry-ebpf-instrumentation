// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package catalog // import "go.opentelemetry.io/obi/pkg/internal/transform/route/catalog"

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/transform/route"
)

const (
	// hostsPath is the catalog's host read. GET with env and host answers the app
	// that serves the host ({owner}) or, for a host several apps share behind one
	// gateway, path rules ({rules: [{match, path, owner, method, headers}]}, with
	// owner for the paths no rule matches; a rule with a method applies to
	// requests with that method only, and a rule with header conditions
	// ([{name, op, value}]) to requests that meet all of them); 404 when no
	// source names the host.
	hostsPath = "/api/v1/route-hosts"

	DefaultMaxHosts = 256

	// Who serves a host changes far less often than its routes, so a host's
	// answer is checked every hostRefreshFactor list refreshes.
	hostRefreshFactor = 3
	// A host no call has gone to for hostIdleFactor list refreshes is dropped,
	// with the lists only it held.
	hostIdleFactor = 12
	// maxHostOwners bounds the lists one host holds: a gateway host can name many
	// apps. Paths of the owners past it keep the other naming steps.
	maxHostOwners = 32
	maxHostRules  = 1000
	maxHostBytes  = 1 << 20

	matchExact  = "exact"
	matchPrefix = "prefix"
	matchRegex  = "regex"
)

// HostTarget receives the lookup that names a process's client spans by the
// host they call. A Target that implements it gets one bound to its pod's env.
type HostTarget interface {
	SetCatalogHosts(route.HostMatcher)
}

type hostKey struct {
	Host string
	Env  string
}

type hostRule struct {
	match string
	path  string
	owner string
	// method, when set, limits the rule to requests with that HTTP method.
	method string
	// headers limit the rule to requests that meet every one of them.
	headers []headerCond
	// canon is headers in one canonical form, to order rules that differ only
	// in their conditions.
	canon string
	// re is a regex rule's pattern, anchored to match the whole path.
	re *regexp.Regexp
}

// Header condition operators, as a gateway configured by Contour applies
// them (treatMissingAsEmpty off).
const (
	opExact       = "exact"
	opNotExact    = "notexact"
	opContains    = "contains"
	opNotContains = "notcontains"
	opRegex       = "regex"
	opPresent     = "present"
	opNotPresent  = "notpresent"
)

// headerCond is one header condition of a rule.
type headerCond struct {
	name  string // lower case
	op    string
	value string
	// re is a regex condition's pattern, anchored to match the whole value.
	re *regexp.Regexp
}

// holds reports whether the request's headers meet c. A header the request
// doesn't carry, or that wasn't seen, meets only notpresent. A header's values
// are compared joined with ",", case-sensitively.
func (c *headerCond) holds(header route.HeaderFunc) bool {
	v, ok := "", false
	if header != nil {
		v, ok = header(c.name)
	}
	if !ok {
		return c.op == opNotPresent
	}
	switch c.op {
	case opExact:
		return v == c.value
	case opNotExact:
		return v != c.value
	case opContains:
		return strings.Contains(v, c.value)
	case opNotContains:
		return !strings.Contains(v, c.value)
	case opRegex:
		return c.re != nil && c.re.MatchString(v)
	case opPresent:
		return true
	}
	return false
}

// headerCondJSON is a header condition as the catalog sends it.
type headerCondJSON struct {
	Name  string  `json:"name"`
	Op    string  `json:"op"`
	Value *string `json:"value"`
}

var headerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// parseHeaderConds reads a rule's header conditions; false when one of them
// isn't valid: a name that isn't a lower-case header name, an unknown op, a
// value on present or notpresent, a missing or empty value on any other op,
// or a regex that doesn't compile.
func parseHeaderConds(in []headerCondJSON) ([]headerCond, bool) {
	if len(in) == 0 {
		return nil, true
	}
	out := make([]headerCond, 0, len(in))
	for _, h := range in {
		c := headerCond{name: h.Name, op: h.Op}
		if !headerName.MatchString(c.name) {
			return nil, false
		}
		switch c.op {
		case opPresent, opNotPresent:
			if h.Value != nil {
				return nil, false
			}
		case opExact, opNotExact, opContains, opNotContains, opRegex:
			if h.Value == nil || *h.Value == "" {
				return nil, false
			}
			c.value = *h.Value
			if c.op == opRegex {
				re, err := regexp.Compile("^(?:" + c.value + ")$")
				if err != nil {
					return nil, false
				}
				c.re = re
			}
		default:
			return nil, false
		}
		out = append(out, c)
	}
	return out, true
}

// canonHeaders is conds in one form whatever order they came in: each as
// name|op|value, sorted, joined with ";".
func canonHeaders(conds []headerCond) string {
	if len(conds) == 0 {
		return ""
	}
	parts := make([]string, len(conds))
	for i, c := range conds {
		parts[i] = c.name + "|" + c.op + "|" + c.value
	}
	slices.Sort(parts)
	return strings.Join(parts, ";")
}

// hostEntry is the catalog's answer for one host a process on this node calls.
type hostEntry struct {
	owner string
	rules []hostRule
	// lists are the lists of the host's owners, held while the host is.
	lists   []Key
	due     time.Time
	failing bool
	// used is when a call last went to the host, in unix nanoseconds.
	used atomic.Int64
}

// ownerFor names the app serving a request with method, path and headers on
// the host, as the gateway in front of it routes the request: h.rules are in
// the gateway's order (see sortRules), and the first rule whose path matches,
// whose method if it names one is the request's, and whose header conditions
// all hold names the app. A request no rule takes goes to the host's owner. An
// unknown method ("") matches only the rules that name no method.
func (h *hostEntry) ownerFor(method, path string, header route.HeaderFunc) string {
	for i := range h.rules {
		r := &h.rules[i]
		if r.method != "" && r.method != method {
			continue
		}
		if r.pathMatches(path) && r.headersHold(header) {
			return r.owner
		}
	}
	return h.owner
}

func (r *hostRule) pathMatches(path string) bool {
	switch r.match {
	case matchExact:
		return r.path == path
	case matchRegex:
		return r.re != nil && r.re.MatchString(path)
	case matchPrefix:
		return strings.HasPrefix(path, r.path)
	}
	return false
}

func (r *hostRule) headersHold(header route.HeaderFunc) bool {
	for i := range r.headers {
		if !r.headers[i].holds(header) {
			return false
		}
	}
	return true
}

// sortRules puts rules in the order an Envoy gateway configured by Contour
// tries its routes, the first match winning: exact rules, then regex rules
// with the longest pattern first, then prefix rules with the longest prefix
// first. Rules of one kind and length go in descending path order. For one
// match and path, a rule limited to a method comes first, then the rule with
// more header conditions, then by canonical conditions ascending.
func sortRules(rules []hostRule) {
	slices.SortStableFunc(rules, func(a, b hostRule) int {
		if ka, kb := matchRank(a.match), matchRank(b.match); ka != kb {
			return ka - kb
		}
		if a.match != matchExact && len(a.path) != len(b.path) {
			return len(b.path) - len(a.path)
		}
		if c := strings.Compare(b.path, a.path); c != 0 {
			return c
		}
		switch {
		case a.method != "" && b.method == "":
			return -1
		case a.method == "" && b.method != "":
			return 1
		}
		if len(a.headers) != len(b.headers) {
			return len(b.headers) - len(a.headers)
		}
		if c := strings.Compare(a.canon, b.canon); c != 0 {
			return c
		}
		return strings.Compare(a.method, b.method)
	})
}

func matchRank(match string) int {
	switch match {
	case matchExact:
		return 0
	case matchRegex:
		return 1
	default:
		return 2
	}
}

// validMethod reports whether m is an HTTP method as a rule names it:
// upper-case letters only.
func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

// hostView is the host lookup given to the processes of one env.
type hostView struct {
	c   *Client
	env string
}

// FindHost names a request to host with the route the app serving the host
// declares for path; "" while the host is being looked up, and when the host,
// its app's list or the path isn't known. method and header pick the host's
// rules that apply to some requests only; header may be nil.
func (v hostView) FindHost(host, method, path string, header route.HeaderFunc) string {
	return v.c.hostRoute(v.env, host, method, path, header)
}

// lookupHost returns the form of host the catalog is asked about, or "" for a
// host no catalog source names: an empty host or an IP address.
func lookupHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func (c *Client) hostRefresh() time.Duration { return c.cfg.Refresh * hostRefreshFactor }
func (c *Client) hostIdle() time.Duration    { return c.cfg.Refresh * hostIdleFactor }

// hostRoute names one client request. A host seen for the first time is looked
// up by Run in the background, so its first calls keep the other naming steps.
func (c *Client) hostRoute(env, host, method, path string, header route.HeaderFunc) string {
	if host = lookupHost(host); host == "" || env == "" {
		return ""
	}
	k := hostKey{Host: host, Env: env}
	now := c.now().UnixNano()

	c.mu.RLock()
	if h := c.hosts[k]; h != nil {
		h.used.Store(now)
		name := ""
		if owner := h.ownerFor(method, path, header); owner != "" {
			if e := c.entries[Key{Service: owner, Env: env}]; e != nil && e.matcher != nil {
				name = e.matcher.Find(path)
			}
		}
		c.mu.RUnlock()
		return name
	}
	full := len(c.hosts) >= c.cfg.MaxHosts
	c.mu.RUnlock()

	if full {
		if c.hostsAtLimit.CompareAndSwap(false, true) {
			c.log.Info("following as many hosts as allowed; calls to other hosts keep the other naming steps",
				"maxHosts", c.cfg.MaxHosts)
		}
		return ""
	}
	c.mu.Lock()
	added := false
	if c.hosts[k] == nil && len(c.hosts) < c.cfg.MaxHosts {
		h := &hostEntry{due: c.now()}
		h.used.Store(now)
		c.hosts[k] = h
		added = true
	}
	c.mu.Unlock()
	if added {
		c.signal()
	}
	return ""
}

// Hosts is the number of hosts followed (the hosts processes on this node call).
func (c *Client) Hosts() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.hosts)
}

// refreshHosts drops the hosts no call has gone to for a while, looks up every
// host that is due, one at a time, and returns when the next one falls due.
func (c *Client) refreshHosts(ctx context.Context) time.Time {
	now := c.now()
	next := now.Add(c.hostRefresh())
	idleSince := now.Add(-c.hostIdle()).UnixNano()
	var due []hostKey
	c.mu.Lock()
	for k, h := range c.hosts {
		if h.used.Load() < idleSince {
			c.dropHostLocked(k, h)
			continue
		}
		if h.due.After(now) {
			if h.due.Before(next) {
				next = h.due
			}
			continue
		}
		due = append(due, k)
	}
	if len(c.hosts) < c.cfg.MaxHosts {
		c.hostsAtLimit.Store(false)
	}
	c.mu.Unlock()

	for _, k := range due {
		if ctx.Err() != nil {
			break
		}
		if when := c.applyHost(k, c.fetchHost(ctx, k)); when.Before(next) {
			next = when
		}
	}
	return next
}

type hostResult struct {
	status int
	owner  string
	rules  []hostRule
	err    error
}

func (c *Client) fetchHost(ctx context.Context, k hostKey) hostResult {
	q := url.Values{"env": {k.Env}, "host": {k.Host}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+hostsPath+"?"+q.Encode(), nil)
	if err != nil {
		return hostResult{err: err}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return hostResult{err: err}
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return hostResult{status: resp.StatusCode}
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return hostResult{err: fmt.Errorf("status %d", resp.StatusCode)}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHostBytes+1))
	if err != nil {
		return hostResult{err: err}
	}
	if len(body) > maxHostBytes {
		return hostResult{err: errTooLarge}
	}
	var ans struct {
		Owner string `json:"owner"`
		Rules []struct {
			Match   string           `json:"match"`
			Path    string           `json:"path"`
			Owner   string           `json:"owner"`
			Method  string           `json:"method"`
			Headers []headerCondJSON `json:"headers"`
		} `json:"rules"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&ans); err != nil {
		return hostResult{err: fmt.Errorf("decoding host: %w", err)}
	}
	if len(ans.Rules) > maxHostRules {
		return hostResult{err: fmt.Errorf("%d path rules, over the limit of %d", len(ans.Rules), maxHostRules)}
	}
	r := hostResult{status: http.StatusOK, owner: ans.Owner}
	for _, ar := range ans.Rules {
		hr := hostRule{match: ar.Match, path: ar.Path, owner: ar.Owner, method: ar.Method}
		if hr.owner == "" || (hr.method != "" && !validMethod(hr.method)) {
			continue
		}
		headers, ok := parseHeaderConds(ar.Headers)
		if !ok {
			continue
		}
		hr.headers, hr.canon = headers, canonHeaders(headers)
		switch hr.match {
		case matchExact, matchPrefix:
		case matchRegex:
			// a gateway's regex route matches the whole path
			re, err := regexp.Compile("^(?:" + hr.path + ")$")
			if err != nil {
				continue
			}
			hr.re = re
		default:
			continue
		}
		r.rules = append(r.rules, hr)
	}
	// sorted once here, so a lookup takes the first rule that matches
	sortRules(r.rules)
	return r
}

// applyHost stores a host's answer, holds the lists of the apps it names and
// returns when the host is next due.
func (c *Client) applyHost(k hostKey, r hostResult) time.Time {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.hosts[k]
	if h == nil {
		// dropped while the request ran
		return now.Add(c.hostRefresh())
	}
	if r.err != nil {
		h.due = now.Add(jitter(c.cfg.Retry))
		h.failing = true
		if !c.hostsFailing {
			c.hostsFailing = true
			c.log.Warn("can't look up the apps serving hosts; keeping the last answers",
				"host", k.Host, "env", k.Env, "error", r.err)
		}
		return h.due
	}
	if h.failing {
		h.failing = false
		if c.hostsFailing {
			c.hostsFailing = false
			c.log.Info("host lookups answered again", "host", k.Host, "env", k.Env)
		}
	}
	h.due = now.Add(jitter(c.hostRefresh()))
	h.owner, h.rules = r.owner, r.rules
	c.log.Debug("looked up the app serving a host", "host", k.Host, "env", k.Env,
		"owner", h.owner, "rules", len(h.rules), "status", r.status)
	if c.holdListsLocked(h, k.Env, now) {
		// a list this host names is fetched right after
		return now
	}
	return h.due
}

// holdListsLocked makes h hold the lists of the apps it names, at most
// maxHostOwners, and releases the ones it no longer names. It reports whether a
// list not held before was added.
func (c *Client) holdListsLocked(h *hostEntry, env string, now time.Time) bool {
	want := make([]Key, 0, 1+len(h.rules))
	add := func(owner string) {
		k := Key{Service: owner, Env: env}
		if owner != "" && len(want) < maxHostOwners && !slices.Contains(want, k) {
			want = append(want, k)
		}
	}
	add(h.owner)
	for i := range h.rules {
		add(h.rules[i].owner)
	}
	added := false
	for _, k := range want {
		if !slices.Contains(h.lists, k) && c.holdLocked(k, now) {
			added = true
		}
	}
	for _, k := range h.lists {
		if !slices.Contains(want, k) {
			c.releaseLocked(k)
		}
	}
	h.lists = want
	return added
}

// holdLocked adds a host's hold on a list, and reports whether the list is new.
func (c *Client) holdLocked(k Key, now time.Time) bool {
	e := c.entries[k]
	added := e == nil
	if added {
		e = &entry{targets: map[app.PID]Target{}, due: now}
		c.entries[k] = e
	}
	e.hosts++
	return added
}

// releaseLocked removes a host's hold on a list; the list goes when nothing
// holds it.
func (c *Client) releaseLocked(k Key) {
	if e := c.entries[k]; e != nil {
		e.hosts--
		c.dropIfUnusedLocked(k, e)
	}
}

func (c *Client) dropHostLocked(k hostKey, h *hostEntry) {
	for _, l := range h.lists {
		c.releaseLocked(l)
	}
	delete(c.hosts, k)
}
