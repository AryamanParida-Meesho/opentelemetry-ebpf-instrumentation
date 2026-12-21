// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/net/http2"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/bhpack"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

type BPFHTTP2Info BpfHttp2GrpcRequestT

type Protocol uint8

// The following consts need to coincide with some C identifiers:
// k_event_type_http_request, k_event_type_grpc_request, k_event_type_http_client,
// k_event_type_grpc_client, k_event_type_sql_client
const (
	HTTP2 Protocol = iota + 1
	GRPC
)

const initialHeaderTableSize = 4096

const (
	// minPendingH2Streams is how many unfinished streams any connection may keep.
	// What it keeps beyond them, up to maxPendingH2Streams, comes out of
	// h2StreamBudget, which all connections share: streams that never finish, as
	// cancelled calls don't, then cost a bounded amount of memory.
	minPendingH2Streams   = 128
	maxPendingH2Streams   = 8192
	maxCompletedH2Streams = 128
)

// h2StreamBudget counts down the streams connections may still keep beyond
// minPendingH2Streams. A stream takes about 500 bytes.
var h2StreamBudget atomic.Int64

func init() { h2StreamBudget.Store(32 * 1024) }

const (
	h2HpackRequestUnreliable  = 0x1
	h2HpackResponseUnreliable = 0x2
	h2HpackNewConnection      = 0x4
)

// validPath tells whether p is '/' followed only by A-Z a-z 0-9 - / . _ ~
// (the same as ^/[A-Za-z0-9\-/._~]*$, without a regular expression per event).
// Anchored to '/': a desynced HPACK dynamic table can resolve :path to another
// field's value (e.g. a traceparent), which must degrade to "*", not a label.
func validPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for i := 1; i < len(p); i++ {
		if c := p[i]; !isAlnum(c) && c != '-' && c != '/' && c != '.' && c != '_' && c != '~' {
			return false
		}
	}
	return true
}

// validContentType tells whether v is one or more of A-Z a-z - / +
// (the same as ^[A-Za-z\-/\+]+$).
func validContentType(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; !isAlpha(c) && c != '-' && c != '/' && c != '+' {
			return false
		}
	}
	return true
}

func isAlpha(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

func isAlnum(c byte) bool { return isAlpha(c) || '0' <= c && c <= '9' }

func isWord(c byte) bool { return isAlnum(c) || c == '_' }

type h2Connection struct {
	hdec      *bhpack.Decoder
	hdecRet   *bhpack.Decoder
	protocol  Protocol
	streams   map[uint32]*h2StreamMeta
	completed map[uint32]struct{}
	// budgeted is how many of streams were taken from h2StreamBudget
	budgeted int
	// gen is the sweep generation of the connection's last record (h2Sweeper);
	// small says its maps were made again empty since; no unanswered stream is
	// older than oldest
	gen    uint32
	small  bool
	oldest uint32
	// last HPACK poisoning generations the kernel reported per direction
	reqGen  uint8
	respGen uint8
	// entries inserted so far by header blocks whose event the kernel dropped,
	// as last reported per direction
	reqLost  uint32
	respLost uint32
	// event type of this connection's request blocks, learnt from blocks that
	// open with a request pseudo-header
	reqType      uint8
	reqTypeKnown bool

	// fromStart: the connection's first header block came with the kernel's
	// new-connection mark, so every request block since was seen, in order.
	fromStart bool
	// authority is the :authority this connection's request blocks carry. While
	// it is the only one ever seen (anchorBroken unset), it anchors the count of
	// the entries a cut request block hides (bhpack.Decoder.RealignOn).
	authority    string
	anchorBroken bool
	// reqCutGen is the request poisoning generation the kernel moves to for a
	// cut request block userspace already counts as a gap; 0 when none is due.
	reqCutGen uint8
}

// requestAnchor is the field that realigns the request table after a gap, and
// false while the connection cannot vouch for one.
func (h2c *h2Connection) requestAnchor() (bhpack.HeaderField, bool) {
	if !h2c.fromStart || h2c.anchorBroken || h2c.authority == "" {
		return bhpack.HeaderField{}, false
	}
	return bhpack.HeaderField{Name: ":authority", Value: h2c.authority}, true
}

// noteRequestAuthority records the :authority of a request block. An HTTP/2
// client keeps one connection per host, so a connection that shows a second
// one no longer anchors anything. Nor does one with a cut block whose
// :authority went unread: the cut may hide a host it inserted. A whole block
// that leaves :authority unread inserted none: it referenced a known one, or
// sent none.
func (h2c *h2Connection) noteRequestAuthority(authority string, cut bool) {
	switch {
	case authority == "":
		h2c.anchorBroken = h2c.anchorBroken || cut
	case h2c.authority == "":
		h2c.authority = authority
	case authority != h2c.authority:
		h2c.anchorBroken = true
	}
}

// nextHpackGen is the poisoning generation the kernel moves to after gen
// (h2_next_hpack_gen): generations skip 0, which means never poisoned.
func nextHpackGen(gen uint8) uint8 {
	if gen == ^uint8(0) {
		return 1
	}
	return gen + 1
}

type h2ResponseMeta struct {
	status int
	grpc   bool
	ok     bool
	// alias is the trace id the app echoed in a traceresponse header or trailer
	alias trace.TraceID
}

type pendingH2Event struct {
	// event is read in place from its ring buffer record: valid while the
	// record is being read, which is as long as a pendingH2Event lives
	event    *BPFHTTP2Info
	response h2ResponseMeta
	// capture is the request header capture to decode; nil decodes event.Data
	capture []byte
}

type h2StreamMeta struct {
	// gen is the sweep generation the stream was first kept in (h2Sweeper)
	gen          uint32
	requestSeen  bool
	request      h2RequestMeta
	requestOK    bool
	responseSeen bool
	response     h2ResponseMeta
}

type h2RequestMeta struct {
	method    string
	path      string
	fullPath  string
	host      string
	hostPort  int
	grpc      bool
	authority string
	userAgent string
	tp        wireTraceContext
}

func byteFramer(data []uint8) *http2.Framer {
	fr := http2.NewFramer(
		// we never write. We can save some resources
		io.Discard,
		bytes.NewReader(data),
	)

	return fr
}

// not all requests for a given stream specify the protocol, but one must
// we remember if we see grpc mentioned and tag the rest of the streams for
// a given connection as grpc. default assumes plain HTTP2
// this is why we need the h2c cache
func getOrInitH2ConnWithTrust(activeGRPCConnections *lru.Cache[uint64, *h2Connection], connID uint64, trustedNew bool) *h2Connection {
	v, _ := lookupH2Conn(activeGRPCConnections, connID, trustedNew)
	return v
}

// lookupH2Conn returns the connection's state, created when it is new, and
// whether the cache already held it.
func lookupH2Conn(activeGRPCConnections *lru.Cache[uint64, *h2Connection], connID uint64, trustedNew bool) (*h2Connection, bool) {
	v, ok := activeGRPCConnections.Get(connID)

	dynamicTableSize := initialHeaderTableSize
	if connID == 0 {
		dynamicTableSize = 0
	}

	if !ok {
		v = &h2Connection{
			hdec:      newH2Decoder(uint32(dynamicTableSize)),
			hdecRet:   newH2Decoder(uint32(dynamicTableSize)),
			protocol:  HTTP2,
			streams:   map[uint32]*h2StreamMeta{},
			completed: map[uint32]struct{}{},
		}
		if connID != 0 && !trustedNew {
			slog.Debug("h2 hpack reset", "reason", "connection seen mid-life", "conn", connID)
			v.hdec.MarkUnreliable()
			v.hdecRet.MarkUnreliable()
		}
		activeGRPCConnections.Add(connID, v)
	}

	return v, ok
}

// h2ConnAt looks up the connection of the event being read and keeps it for
// the event's further lookups (h2Conn).
func (parseContext *EBPFParseContext) h2ConnAt(connID uint64, trustedNew bool) (*h2Connection, bool) {
	h2c, known := lookupH2Conn(parseContext.h2c, connID, trustedNew)
	parseContext.h2cLast, parseContext.h2cLastID = h2c, connID
	return h2c, known
}

// h2Conn is getOrInitH2Conn for the event being read. The connection the
// latest lookup returned is still in the cache, as only a lookup adds to it
// and evicts, so a lookup of the same connection returns it directly.
func (parseContext *EBPFParseContext) h2Conn(connID uint64) *h2Connection {
	if parseContext.h2cLast != nil && parseContext.h2cLastID == connID {
		return parseContext.h2cLast
	}
	h2c, _ := parseContext.h2ConnAt(connID, true)
	return h2c
}

func getOrInitH2Conn(activeGRPCConnections *lru.Cache[uint64, *h2Connection], connID uint64) *h2Connection {
	return getOrInitH2ConnWithTrust(activeGRPCConnections, connID, true)
}

func protocolIsGRPC(activeGRPCConnections *lru.Cache[uint64, *h2Connection], connID uint64) {
	h2c := getOrInitH2Conn(activeGRPCConnections, connID)
	if h2c != nil {
		h2c.protocol = GRPC
	}
}

var commonHDec = bhpack.NewDecoder(0, nil)

func isHTTPOp(op string) bool {
	return op == "GET" || op == "POST" || op == "PATCH" || op == "DELETE" || op == "OPTIONS" || op == "HEAD"
}

func handleHeaderField(hf *bhpack.HeaderField) bool {
	switch hf.Name {
	case ":method":
		if isHTTPOp(hf.Value) {
			return true
		}
	case ":scheme":
		if hf.Value == "http" {
			return true
		}
	case "traceparent":
		return true
	case ":path":
		val := hf.Value
		if pos := strings.Index(val, "?"); pos >= 0 {
			val = val[:pos]
		}
		if validPath(val) {
			return true
		}
	case "content-type":
		val := hf.Value
		if validContentType(val) {
			return true
		}
	case "grpc-status":
		return true
	}

	return false
}

func knownFrameKeys(fr *http2.Framer, hf *http2.HeadersFrame) bool {
	knownCount := 0
	commonHDec.SetEmitFunc(func(hf bhpack.HeaderField) {
		if handleHeaderField(&hf) {
			knownCount++
		}
	})
	// Lose reference to MetaHeadersFrame:
	defer commonHDec.SetEmitFunc(func(_ bhpack.HeaderField) {})
	defer commonHDec.Close()

	frag := hf.HeaderBlockFragment()
	for {
		if _, err := commonHDec.Write(frag); err != nil {
			break
		}
		if hf.HeadersEnded() {
			break
		}
		hff, err := fr.ReadFrame()
		if err != nil {
			break
		}
		cf, ok := hff.(*http2.ContinuationFrame)
		if !ok {
			break
		}
		frag = cf.HeaderBlockFragment()
	}

	return knownCount > 1
}

// hpackFieldStart is the offset of the first header field in frag, past the dynamic table size
// updates a block may open with. Negative when the block holds no field.
func hpackFieldStart(frag []byte) int {
	const (
		sizeUpdate     = 0x20
		sizeUpdateMask = 0xe0
		intPrefix5     = 0x1f
		more           = 0x80
	)

	i := 0
	for i < len(frag) && frag[i]&sizeUpdateMask == sizeUpdate {
		if frag[i]&intPrefix5 != intPrefix5 {
			i++
			continue
		}
		i++
		for i < len(frag) && frag[i]&more != 0 {
			i++
		}
		i++
	}

	if i >= len(frag) {
		return -1
	}

	return i
}

// A block opening with :status is a response. Indexed forms carry the whole field; literal
// forms reference only the name, and every static entry 8-14 names :status.
func hpackOpensResponse(frag []byte) bool {
	const (
		statusFirst = 8
		statusLast  = 14
		indexed     = 0x80
		formMask    = 0x40 | 0x10
	)

	i := hpackFieldStart(frag)
	if i < 0 {
		return false
	}

	b := frag[i]
	if b&indexed != 0 {
		idx := b &^ byte(indexed)
		return idx >= statusFirst && idx <= statusLast
	}

	idx := b &^ byte(formMask)
	if idx < statusFirst || idx > statusLast {
		return false
	}

	// 0x50 is not a literal prefix, so the form must be checked, not just the index
	return b&formMask != formMask
}

func readMetaFrame(parseContext *EBPFParseContext, connID uint64, fr *http2.Framer, hf *http2.HeadersFrame) (string, string, string, string, bool, bool) {
	method, path, contentType, authority, ok, isResponse, _, _ := readMetaFrameWithTP(parseContext, connID, fr, hf)
	return method, path, contentType, authority, ok, isResponse
}

// readMetaFrameWithTP is readMetaFrame that also returns the traceparent the app
// put on the wire, if the request carried one, and its user-agent.
func readMetaFrameWithTP(parseContext *EBPFParseContext, connID uint64, fr *http2.Framer, hf *http2.HeadersFrame) (string, string, string, string, bool, bool, wireTraceContext, string) {
	h2c := parseContext.h2Conn(connID)
	if h2c == nil {
		return "", "", "", "", false, false, wireTraceContext{}, ""
	}

	f := parseContext.h2RequestFields(h2c)
	h2c.hdec.SetEmitFunc(f.emit)
	// Lose reference to MetaHeadersFrame:
	defer h2c.hdec.SetEmitFunc(func(_ bhpack.HeaderField) {})
	defer h2c.hdec.Close()

	frag := hf.HeaderBlockFragment()

	// HPACK state is per direction. Decoding a response block with the request decoder
	// desyncs its dynamic table against the peer's, so every later index resolves wrong.
	if hpackOpensResponse(frag) {
		return f.method, f.path, f.contentType, f.authority, f.ok, true, f.tp, f.userAgent
	}

	// a cut block before this one left the entries it inserted unseen: count
	// them from this block's reference to the connection's one :authority
	if h2c.hdec.GapPending() {
		if anchor, anchored := h2c.requestAnchor(); anchored {
			realigned := h2c.hdec.RealignOn(frag, anchor)
			slog.Debug("h2 hpack gap", "conn", connID, "realigned", realigned)
		}
	}

	for {
		if _, err := h2c.hdec.Write(frag); err != nil {
			return f.method, f.path, f.contentType, f.authority, f.ok, f.isResponse, f.tp, f.userAgent
		}
		if hf.HeadersEnded() {
			break
		}
		hff, err := fr.ReadFrame()
		if err != nil {
			break
		}
		cf, ok := hff.(*http2.ContinuationFrame)
		if !ok {
			break
		}
		frag = cf.HeaderBlockFragment()
	}

	return f.method, f.path, f.contentType, f.authority, f.ok, f.isResponse, f.tp, f.userAgent
}

// h2FieldScratch holds what the request and response header decoders fill in.
// A parse context's one parse loop decodes one header block at a time, so its
// scratch serves every block, and the decoders' emit functions are bound once
// instead of a closure per block. The fields carry the connection the block
// belongs to, so a gRPC header marks it without looking it up again.
type h2FieldScratch struct {
	req  h2RequestFields
	resp h2ResponseFields
}

// h2RequestFields is what a request header block names.
type h2RequestFields struct {
	h2c                                             *h2Connection
	method, path, contentType, authority, userAgent string
	ok, isResponse                                  bool
	tp                                              wireTraceContext
	emit                                            func(bhpack.HeaderField)
}

// h2RequestFields returns the context's request fields, emptied, for a block
// of the connection.
func (ctx *EBPFParseContext) h2RequestFields(h2c *h2Connection) *h2RequestFields {
	f := &ctx.h2fields.req
	emit := f.emit
	if emit == nil {
		emit = f.onField
	}
	*f = h2RequestFields{h2c: h2c, emit: emit}
	return f
}

func (f *h2RequestFields) onField(hf bhpack.HeaderField) {
	if c, found := wireTraceContextField(hf, "traceparent"); found {
		f.tp = c
		return
	}
	switch hf.Name {
	case ":method":
		f.method = hf.Value
		f.ok = true
	case ":path":
		f.path = hf.Value
		f.ok = true
	case ":authority":
		f.authority = hf.Value
		f.ok = true
	case ":status":
		// only responses carry :status — this HEADERS was misread as a request start
		f.isResponse = true
	case "content-type":
		f.contentType = hf.Value
		if isGRPCContentType(f.contentType) {
			f.h2c.protocol = GRPC
		}
		f.ok = true
	case "user-agent":
		f.userAgent = hf.Value
	}
}

// h2ResponseFields is what a response header block names.
type h2ResponseFields struct {
	h2c      *h2Connection
	status   int
	grpc, ok bool
	alias    trace.TraceID
	emit     func(bhpack.HeaderField)
}

// h2ResponseFields returns the context's response fields, emptied, for a block
// of the connection.
func (ctx *EBPFParseContext) h2ResponseFields(h2c *h2Connection) *h2ResponseFields {
	f := &ctx.h2fields.resp
	emit := f.emit
	if emit == nil {
		emit = f.onField
	}
	*f = h2ResponseFields{h2c: h2c, emit: emit}
	return f
}

func (f *h2ResponseFields) onField(hf bhpack.HeaderField) {
	if c, found := wireTraceContextField(hf, "traceresponse"); found {
		f.alias = c.traceID
		return
	}
	// grpc requests may have :status and grpc-status. :status will be HTTP code.
	// we prefer the grpc one if it exists, it's always later since : tagged headers
	// end up first in the headers list.
	switch hf.Name {
	case ":status":
		if !f.grpc { // only set the HTTP status if we didn't find grpc status
			f.status, _ = strconv.Atoi(hf.Value)
		}
		f.ok = true
	case "grpc-status":
		f.status, _ = strconv.Atoi(hf.Value)
		f.h2c.protocol = GRPC
		f.grpc = true
		f.ok = true
	case "grpc-message":
		if hf.Value != "" {
			if !f.grpc { // unset or we have the HTTP status
				f.status = 2
			}
		}
		f.h2c.protocol = GRPC
		f.grpc = true
		f.ok = true
	}
}

func http2grpcStatus(status int) int {
	if status < 100 {
		return status
	}
	if status < 400 {
		return 0
	}

	return 2 // Unknown
}

func readRetMetaFrame(parseContext *EBPFParseContext, connID uint64, fr *http2.Framer, hf *http2.HeadersFrame) (int, bool, bool) {
	meta := readRetMeta(parseContext, connID, fr, hf)
	return meta.status, meta.grpc, meta.ok
}

// readRetMeta decodes a response header block: status, protocol and the
// traceresponse alias when the app echoed one.
func readRetMeta(parseContext *EBPFParseContext, connID uint64, fr *http2.Framer, hf *http2.HeadersFrame) h2ResponseMeta {
	status, grpc, ok, alias := readRetMetaFrameWithAlias(parseContext, connID, fr, hf)
	return h2ResponseMeta{status: status, grpc: grpc, ok: ok, alias: alias}
}

func readRetMetaFrameWithAlias(parseContext *EBPFParseContext, connID uint64, fr *http2.Framer, hf *http2.HeadersFrame) (int, bool, bool, trace.TraceID) {
	h2c := parseContext.h2Conn(connID)
	if h2c == nil {
		return 0, false, false, trace.TraceID{}
	}

	f := parseContext.h2ResponseFields(h2c)
	h2c.hdecRet.SetEmitFunc(f.emit)
	// Lose reference to MetaHeadersFrame:
	defer h2c.hdecRet.SetEmitFunc(func(_ bhpack.HeaderField) {})
	defer h2c.hdecRet.Close()

	frag := hf.HeaderBlockFragment()
	for {
		if _, err := h2c.hdecRet.Write(frag); err != nil {
			return f.status, f.grpc, f.ok, f.alias
		}

		if hf.HeadersEnded() {
			break
		}
		frame, err := fr.ReadFrame()
		if err != nil {
			return f.status, f.grpc, f.ok, f.alias
		}
		continuation, isCont := frame.(*http2.ContinuationFrame)
		if !isCont {
			return f.status, f.grpc, f.ok, f.alias
		}
		frag = continuation.HeaderBlockFragment()
		if continuation.HeadersEnded() {
			if _, err := h2c.hdecRet.Write(frag); err != nil {
				return f.status, f.grpc, f.ok, f.alias
			}
			break
		}
	}

	return f.status, f.grpc, f.ok, f.alias
}

// splitAuthority parses host and, when present, port out of an :authority
// pseudo-header, mirroring how the HTTP/1.x Host: header is handled. Unlike
// Host:, gRPC clients (e.g. grpc-go) typically set :authority to host:port.
func splitAuthority(authority string) (host string, port int) {
	// without a colon there is no port: SplitHostPort would only build an error
	if strings.IndexByte(authority, ':') < 0 {
		return authority, 0
	}
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, 0
	}
	port, _ = strconv.Atoi(p)
	return h, port
}

func http2InfoToSpan(info *BPFHTTP2Info, method, path, fullPath, peer, host string, hostPort int, status int, protocol Protocol, authority string) request.Span {
	return request.Span{
		Type:              info.eventType(protocol),
		ProtoVersion:      request.ProtoVersionHTTP2,
		Method:            method,
		Path:              removeQuery(path),
		FullPath:          fullPath,
		Peer:              peer,
		PeerPort:          int(info.ConnInfo.S_port),
		Host:              host,
		HostPort:          hostPort,
		ContentLength:     int64(info.Len),
		RequestStart:      int64(info.StartMonotimeNs),
		Start:             int64(info.StartMonotimeNs),
		End:               int64(info.EndMonotimeNs),
		Status:            status,
		TraceID:           trace.TraceID(info.Tp.TraceId),
		SpanID:            trace.SpanID(info.Tp.SpanId),
		ParentSpanID:      trace.SpanID(info.Tp.ParentId),
		ParentConditional: info.ParentStatus == parentStatusConditional,
		TraceFlags:        info.Tp.Flags,
		Pid: request.PidInfo{
			HostPID:   app.PID(info.Pid.HostPid),
			UserPID:   app.PID(info.Pid.UserPid),
			Namespace: info.Pid.Ns,
		},
		RequestAuthority: authority,
	}
}

// The eBPF kernel side gives us information only if the event type is server or client. We reuse what's
// done for HTTP 1.1. We figure out what the protocol is by looking at the response status, is it :grpc-status,
// or :status. Then we know what the protocol actually is.
func (event *BPFHTTP2Info) eventType(protocol Protocol) request.EventType {
	eventType := request.EventType(event.Type)

	switch protocol {
	case HTTP2:
		return eventType // just use HTTP as is, no special handling
	case GRPC:
		switch eventType {
		case request.EventTypeHTTP:
			return request.EventTypeGRPC
		case request.EventTypeHTTPClient:
			return request.EventTypeGRPCClient
		}
	}

	return 0
}

func readFrameHeader(buf []byte) (http2.FrameHeader, error) {
	if len(buf) < frameHeaderLen {
		return http2.FrameHeader{}, errors.New("EOF")
	}
	return http2.FrameHeader{
		Length:   (uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])),
		Type:     http2.FrameType(buf[3]),
		Flags:    http2.Flags(buf[4]),
		StreamID: binary.BigEndian.Uint32(buf[5:]) & (1<<31 - 1),
	}, nil
}

func capturedHeaderBlockComplete(buf []byte) bool {
	if complete, read := headerFramesComplete(buf); read {
		return complete
	}
	if frameOverrunsBeforeHeadersEnd(buf) {
		return false
	}
	framer := byteFramer(buf)
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return false
		}
		headers, ok := frame.(*http2.HeadersFrame)
		if !ok {
			continue
		}
		if headers.HeadersEnded() {
			return true
		}
		for {
			frame, err = framer.ReadFrame()
			if err != nil {
				return false
			}
			continuation, ok := frame.(*http2.ContinuationFrame)
			if !ok {
				return false
			}
			if continuation.HeadersEnded() {
				return true
			}
		}
	}
}

// headerFramesComplete reads buf in place when it opens with a HEADERS frame,
// as a header event's capture does, and reports what reading it with an
// http2.Framer would: whether the header block ends inside buf, each of its
// frames valid and in order. read is false for a capture opening with another
// frame type, left to the Framer.
func headerFramesComplete(buf []byte) (complete, read bool) {
	var blockStream uint32 // the stream of a header block awaiting CONTINUATION
	for p := buf; ; {
		fh, err := readFrameHeader(p)
		if err != nil {
			return false, true
		}
		switch {
		case blockStream != 0:
			if fh.Type != http2.FrameContinuation || fh.StreamID != blockStream {
				return false, true // the Framer's frame order check fails it
			}
		case fh.Type != http2.FrameHeaders:
			// a CONTINUATION fails the order check; another type is not ours to read
			return false, fh.Type == http2.FrameContinuation
		}
		payload := p[frameHeaderLen:]
		if uint64(fh.Length) > uint64(len(payload)) {
			return false, true // the frame runs past the capture
		}
		if fh.Type == http2.FrameHeaders {
			if _, ok := headersFragment(fh, payload[:fh.Length]); !ok {
				return false, true
			}
		}
		if fh.Flags&http2.FlagHeadersEndHeaders != 0 {
			return true, true
		}
		blockStream = fh.StreamID
		p = payload[fh.Length:]
	}
}

// headersFragment is the header block fragment of a HEADERS frame's payload p,
// in place: p without the pad length, priority fields and padding. ok is false
// where http2.Framer fails the frame.
func headersFragment(fh http2.FrameHeader, p []byte) (_ []byte, ok bool) {
	if fh.StreamID == 0 {
		return nil, false
	}
	padLength := 0
	if fh.Flags&http2.FlagHeadersPadded != 0 {
		if len(p) < 1 {
			return nil, false
		}
		padLength, p = int(p[0]), p[1:]
	}
	if fh.Flags&http2.FlagHeadersPriority != 0 {
		if len(p) < 5 { // stream dependency and weight
			return nil, false
		}
		p = p[5:]
	}
	if len(p) < padLength {
		return nil, false
	}
	return p[:len(p)-padLength], true
}

// firstHeadersFragment is the header block fragment of buf's first frame when it
// is a HEADERS frame, read in place. A frame cut by the end of buf is read up to
// there, as with truncateCapturedFrame.
func firstHeadersFragment(buf []byte) ([]byte, bool) {
	fh, err := readFrameHeader(buf)
	if err != nil || fh.Type != http2.FrameHeaders {
		return nil, false
	}
	payload := buf[frameHeaderLen:]
	if uint64(fh.Length) <= uint64(len(payload)) {
		payload = payload[:fh.Length]
	} else if len(payload) == 0 {
		return nil, false // nothing of the frame to read
	}
	return headersFragment(fh, payload)
}

// frameOverrunsBeforeHeadersEnd reports, from the frame headers alone, whether a
// frame of buf runs past its end before a HEADERS or CONTINUATION frame with
// END_HEADERS. Such a capture holds no complete header block: reading its
// frames fails on that frame, but only after allocating a buffer the frame's
// size, a whole header block for a capture cut after its first bytes.
func frameOverrunsBeforeHeadersEnd(buf []byte) bool {
	for p := buf; ; {
		fh, err := readFrameHeader(p)
		if err != nil || uint64(fh.Length) > uint64(len(p)-frameHeaderLen) {
			return true
		}
		if fh.Flags&http2.FlagHeadersEndHeaders != 0 && (fh.Type == http2.FrameHeaders || fh.Type == http2.FrameContinuation) {
			return false
		}
		p = p[frameHeaderLen+int(fh.Length):]
	}
}

// firstFrameOverruns reports whether buf's first frame claims more payload than
// buf holds after its header: a capture cut inside that frame.
func firstFrameOverruns(buf []byte) bool {
	fh, err := readFrameHeader(buf)
	return err == nil && uint64(fh.Length) > uint64(len(buf)-frameHeaderLen)
}

func truncateCapturedFrame(buf []byte) []byte {
	return truncateCapturedFrameInto(nil, buf)
}

// truncateCapturedFrameInto is truncateCapturedFrame making its copy, when it
// needs one, over dst's storage. buf itself is never written.
func truncateCapturedFrameInto(dst, buf []byte) []byte {
	if len(buf) <= frameHeaderLen {
		return buf
	}
	fh, err := readFrameHeader(buf)
	if err != nil || fh.Length <= uint32(len(buf)-frameHeaderLen) {
		return buf
	}
	truncated := append(dst[:0], buf...)
	newLen := len(truncated) - frameHeaderLen
	truncated[0] = uint8(newLen >> 16)
	truncated[1] = uint8(newLen >> 8)
	truncated[2] = uint8(newLen)
	return truncated
}

// When streamID is set, HEADERS of other streams are skipped: a capture that starts at a DATA frame can contain them.
func readResponseMeta(parseContext *EBPFParseContext, connID uint64, event *BPFHTTP2Info, streamID uint32) h2ResponseMeta {
	bLen := len(event.RetData)
	if event.Flags == EventTypeKHTTP2ResponseHeaders && event.Len >= 0 && event.Len < int32(bLen) {
		bLen = int(event.Len)
	}
	return readResponseMetaBuf(parseContext, connID, event.RetData[:bLen], streamID)
}

func readResponseMetaBuf(parseContext *EBPFParseContext, connID uint64, buf []byte, streamID uint32) h2ResponseMeta {
	frames := &parseContext.h2frames
	retFramer := frames.framer(frames.truncate(buf))
	for {
		frame, err := retFramer.ReadFrame()
		if err != nil {
			return h2ResponseMeta{}
		}

		if headers, ok := frame.(*http2.HeadersFrame); ok && (streamID == 0 || headers.StreamID == streamID) {
			return readRetMeta(parseContext, connID, retFramer, headers)
		}
	}
}

// http2EventToSpan builds the span of a request header capture and applies the
// trace context the app put on the wire.
func http2EventToSpan(parseContext *EBPFParseContext, pending *pendingH2Event) (request.Span, bool, error) {
	span, tp, ignore, err := http2EventToSpanWithTP(parseContext, pending)
	if !ignore && err == nil {
		applyH2WireContext(&span, tp, pending.response.alias)
	}
	return span, ignore, err
}

//nolint:cyclop
func http2EventToSpanWithTP(parseContext *EBPFParseContext, pending *pendingH2Event) (request.Span, wireTraceContext, bool, error) {
	event := pending.event
	var tp wireTraceContext
	capture := pending.capture
	if capture == nil {
		bLen := len(event.Data)
		if event.Len < int32(bLen) {
			bLen = int(event.Len)
		}
		capture = event.Data[:bLen]
	}
	bLen := len(capture)

	// A capture cut inside its first frame is read as that frame up to the cut
	// (the retry below). Truncating it first spares reading it whole, which
	// fails only after allocating a buffer the whole frame's size.
	captureFrames := &parseContext.h2frames
	frames := capture
	if bLen > frameHeaderLen && firstFrameOverruns(capture) {
		frames = captureFrames.truncate(capture)
	}
	framer := captureFrames.framer(frames)

	// We don't set the framer.ReadMetaHeaders function to hpack.NewDecoder because
	// the http2.MetaHeadersFrame code wants a full grpc buffer with all the fields,
	// and if it sees our partially captured eBPF buffers, it will not parse the frame
	// while returning a (nil, error) tuple. We read the meta frame ourselves as long as
	// we can and terminate without an error when things fail to decode because of
	// partial buffers.

	status := pending.response.status
	eventType := HTTP2
	connID := event.NewConnId

	for {
		f, err := framer.ReadFrame()
		if err != nil {
			fail := true
			// We could have read incomplete buffer from eBPF, if the grpc request was
			// too large. In this case the frame will be with size bigger than our buffer.
			// We don't care about what's all in this request, we want to see if we can
			// find the method and path, so we attempt to adjust the frame size and re-read.
			if strings.Contains(err.Error(), "unexpected EOF") && bLen > frameHeaderLen {
				truncated := captureFrames.truncate(capture)
				if len(truncated) == bLen && !bytes.Equal(truncated, capture) {
					framer = captureFrames.framer(truncated)

					f, err = framer.ReadFrame()
					if err == nil {
						fail = false
					}
				}
			}
			if fail {
				break
			}
		}

		if ff, ok := f.(*http2.HeadersFrame); ok {
			method, path, contentType, authority, ok, isResponse, wireTP, userAgent := readMetaFrameWithTP(parseContext, connID, framer, ff)
			if isResponse {
				return request.Span{}, tp, true, nil // response HEADERS misread as a request start
			}
			tp = wireTP
			fullPath := path
			if pos := strings.Index(path, "?"); pos >= 0 {
				path = path[:pos]
			}
			if path == "" || !validPath(path) {
				path = "*"
			}

			// We read nothing of value
			if !ok && !pending.response.ok {
				return request.Span{}, tp, true, nil
			}

			if eventType != GRPC && h2RequestIsGRPC(method, path, contentType, pending.response.grpc, event.Ssl == 0) {
				eventType = GRPC
				status = http2grpcStatus(status)
			}

			peer := ""
			host := ""
			hostPort := int(event.ConnInfo.D_port)
			if event.ConnInfo.S_port != 0 || event.ConnInfo.D_port != 0 {
				source, target := (*BPFConnInfo)(unsafe.Pointer(&event.ConnInfo)).reqHostInfo()
				host = target
				peer = source
			} else {
				host, hostPort = splitAuthority(authority)
			}

			span := http2InfoToSpan(event, method, path, fullPath, peer, host, hostPort, status, eventType, authority)
			if span.UserAgent == "" {
				// as an HTTP/1.1 request's span carries it
				span.UserAgent = userAgent
			}
			return span, tp, false, nil
		}
	}

	return request.Span{}, tp, true, nil // ignore if we couldn't parse it
}

// markH2DecodersUnreliable restarts table tracking in each direction where the
// kernel reports a gap in the header stream it has not reported before.
//
// The kernel marks a cut request block with a new generation right after it
// sends the block, so that generation is no new gap when userspace counts the
// cut itself (reqCutGen). Any other new generation is: a block lost outright.
// A header block built after the cut without it means the kernel did not count
// the cut; completion events are no such sign, as a stream's completion can
// carry the generation from its start.
func markH2DecodersUnreliable(h2c *h2Connection, event *BPFHTTP2Info, headerEvent bool) {
	cutGen := h2c.reqCutGen
	if hpackGapSince(&h2c.reqGen, event.ReqHpackGen, event.HpackFlags&h2HpackRequestUnreliable != 0) {
		h2c.reqCutGen = 0
		if cutGen != 0 && event.ReqHpackGen == cutGen {
			slog.Debug("h2 hpack gap already counted", "dir", "request", "conn", event.NewConnId, "gen", cutGen)
		} else {
			slog.Debug("h2 hpack reset", "reason", "kernel gap", "dir", "request", "conn", event.NewConnId, "gen", event.ReqHpackGen)
			h2c.hdec.MarkUnreliable()
			// a lost block may have carried another :authority unseen
			h2c.anchorBroken = true
		}
	} else if headerEvent {
		h2c.reqCutGen = 0
	}
	if hpackGapSince(&h2c.respGen, event.RespHpackGen, event.HpackFlags&h2HpackResponseUnreliable != 0) {
		slog.Debug("h2 hpack reset", "reason", "kernel gap", "dir", "response", "conn", event.NewConnId, "gen", event.RespHpackGen)
		h2c.hdecRet.MarkUnreliable()
	}
	skipDroppedH2Inserts(h2c, event)
}

// skipDroppedH2Inserts makes room in each table for the entries of header blocks
// whose event the ring buffer had no room for. The kernel counted them, so the
// names tracked before the drop stay readable. It comes after the gap checks: a
// restarted table is empty, and unknown entries in it change nothing.
func skipDroppedH2Inserts(h2c *h2Connection, event *BPFHTTP2Info) {
	if n := hpackLostSince(&h2c.reqLost, event.ReqHpackLost); n > 0 {
		slog.Debug("h2 hpack dropped block", "dir", "request", "conn", event.NewConnId, "entries", n)
		h2c.hdec.SkipInserts(n)
		// a dropped block may have carried another :authority unseen
		h2c.anchorBroken = true
	}
	if n := hpackLostSince(&h2c.respLost, event.RespHpackLost); n > 0 {
		slog.Debug("h2 hpack dropped block", "dir", "response", "conn", event.NewConnId, "entries", n)
		h2c.hdecRet.SkipInserts(n)
	}
}

// hpackLostSince is how many entries total counts beyond the last report. A late
// event from before it reports none.
func hpackLostSince(last *uint32, total uint32) uint32 {
	n := total - *last
	if int32(n) <= 0 {
		return 0
	}
	*last = total
	return n
}

// markH2RequestCut handles a request block decoded only up to a cut. With an
// :authority to anchor on, the request table keeps its entries and counts the
// hidden ones from the next block (bhpack.Decoder.MarkGap); the kernel marks
// the same cut with its next poisoning generation, which is then no new gap.
// Without one, tracking restarts after the block.
func markH2RequestCut(h2c *h2Connection, event *BPFHTTP2Info) {
	if _, anchored := h2c.requestAnchor(); !anchored {
		h2c.hdec.MarkUnreliable()
		return
	}
	h2c.hdec.MarkGap()
	h2c.reqCutGen = nextHpackGen(event.ReqHpackGen)
}

// decodeOutOfOrder runs decode against throwaway decoders. A block taken outside
// the in-order header stream must neither resolve against the tracked tables
// nor change them; a header block that was lost outright is reported by the
// kernel as a gap instead.
func decodeOutOfOrder[T any](h2c *h2Connection, decode func() T) T {
	hdec, hdecRet := h2c.hdec, h2c.hdecRet
	h2c.hdec, h2c.hdecRet = scratchH2Decoder(), scratchH2Decoder()
	defer func() { h2c.hdec, h2c.hdecRet = hdec, hdecRet }()
	return decode()
}

func scratchH2Decoder() *bhpack.Decoder {
	d := newH2Decoder(initialHeaderTableSize)
	d.MarkUnreliable()
	return d
}

// newH2Decoder returns a decoder for one direction of a connection that
// decodes the values of the fields the request and response readers use
// (h2ValueWanted), keeps the others' lengths only, and hands the readers only
// the fields they use.
func newH2Decoder(dynamicTableSize uint32) *bhpack.Decoder {
	d := bhpack.NewDecoder(dynamicTableSize, nil)
	d.SetValueFilter(h2ValueWanted)
	d.EmitWantedOnly()
	return d
}

// h2ValueWanted names the fields whose values the header block readers use:
// the pseudo-headers, the ones h2RequestFields and h2ResponseFields read, and
// the trace context headers.
func h2ValueWanted(name string) bool {
	if strings.HasPrefix(name, ":") {
		return true
	}
	switch name {
	case "content-type", "user-agent", "traceparent", "traceresponse", "grpc-status", "grpc-message":
		return true
	}
	return false
}

// hpackGapSince reports whether gen is a poisoning generation newer than the last
// one seen. The kernel's poisoning is sticky, so only a new generation is a new
// gap: restarting on every flagged event would discard the table tracking that
// lets the decoder recover. Without a generation (no connection state in the
// kernel) the flag alone decides.
func hpackGapSince(last *uint8, gen uint8, flagged bool) bool {
	if gen == 0 {
		return flagged
	}
	// a late event from before the last seen generation reports no new gap
	if gen == *last || (*last != 0 && int8(gen-*last) < 0) {
		return false
	}
	*last = gen
	return true
}

func getOrInitH2Stream(h2c *h2Connection, streamID uint32) *h2StreamMeta {
	if stream := h2c.streams[streamID]; stream != nil {
		return stream
	}
	return newH2Stream(h2c, streamID)
}

// newH2Stream keeps a record for a stream the connection does not hold yet.
func newH2Stream(h2c *h2Connection, streamID uint32) *h2StreamMeta {
	if !h2c.roomForStream() {
		h2c.dropOldStreams()
	}
	stream := h2StreamPool.Get().(*h2StreamMeta)
	h2c.streams[streamID] = stream
	return stream
}

// h2StreamPool holds emptied stream records: a finished request hands its
// record back once its span is built, for the next stream.
var h2StreamPool = sync.Pool{New: func() any { return new(h2StreamMeta) }}

// releaseH2Stream empties a stream record no connection holds any more and
// keeps it for the next stream.
func releaseH2Stream(stream *h2StreamMeta) {
	*stream = h2StreamMeta{}
	h2StreamPool.Put(stream)
}

// roomForStream reports whether the connection may keep one more stream, and
// takes it from the shared budget when the connection's own share is used up.
func (h2c *h2Connection) roomForStream() bool {
	n := len(h2c.streams)
	if n < minPendingH2Streams {
		return true
	}
	if n >= maxPendingH2Streams {
		return false
	}
	if h2StreamBudget.Add(-1) < 0 {
		h2StreamBudget.Add(1)
		return false
	}
	h2c.budgeted++
	return true
}

// dropOldStreams forgets the older half of the unfinished streams: stream ids
// grow, and the calls most likely to finish yet are the latest. The HPACK tables
// stay in sync, as they only depend on every header block being decoded in order.
func (h2c *h2Connection) dropOldStreams() {
	slog.Debug("h2 pending streams overflow", "streams", len(h2c.streams))
	ids := slices.Sorted(maps.Keys(h2c.streams))
	for _, id := range ids[:(len(ids)+1)/2] {
		delete(h2c.streams, id)
	}
	h2c.settleBudget()
}

// dropStreams forgets every stream of a connection that is no longer tracked.
func (h2c *h2Connection) dropStreams() {
	clear(h2c.streams)
	h2c.settleBudget()
}

// settleBudget gives back what the connection holds of the shared budget beyond
// what its streams need.
func (h2c *h2Connection) settleBudget() {
	if spare := h2c.budgeted - max(len(h2c.streams)-minPendingH2Streams, 0); spare > 0 {
		h2c.budgeted -= spare
		h2StreamBudget.Add(int64(spare))
	}
}

const (
	// h2SweepEvery is how often the kept connections are swept, at most: the
	// clock is read once per h2SweepCheck new streams.
	h2SweepEvery = 10 * time.Second
	h2SweepCheck = 64
	// h2UnansweredGens is how many sweeps a stream the server has not answered
	// is kept for, 50 to 60 s. Nothing else ends such a stream: a call cancelled
	// at its deadline (RST_STREAM) never ends on the wire, nor does a stream of a
	// connection that closed, and the cache drops a closed connection only when
	// 10,240 newer ones push it out. A stream the server answered (its headers
	// came) is kept until it ends, as a long stream is.
	h2UnansweredGens = 6
)

// h2Sweeper forgets streams the server never answered, and makes the maps of
// idle connections small again: with cancelled calls or connections that
// close, they would otherwise hold up to 128 streams each for every one of the
// 10,240 connections the cache keeps.
type h2Sweeper struct {
	gen    uint32
	news   uint32
	nextAt time.Time
}

// tick counts a new stream and sweeps the cache when h2SweepEvery has passed.
func (s *h2Sweeper) tick(conns *lru.Cache[uint64, *h2Connection]) {
	if s.news++; s.news%h2SweepCheck != 0 {
		return
	}
	now := time.Now()
	if now.Before(s.nextAt) {
		return
	}
	s.nextAt = now.Add(h2SweepEvery)
	s.gen++
	for _, h2c := range conns.Values() {
		h2c.sweep(s.gen)
	}
}

// stamp records the sweep generation a new stream is first kept in.
func (h2c *h2Connection) stamp(stream *h2StreamMeta, gen uint32) {
	stream.gen = gen
	if len(h2c.streams) == 1 {
		h2c.oldest = gen
	}
}

// sweep forgets the streams of the connection that waited h2UnansweredGens
// sweeps for the server's headers, and when the connection is idle as long,
// starts its maps again empty: a map keeps the room of the most it ever held.
// A connection whose unanswered streams are all younger is not looked through.
func (h2c *h2Connection) sweep(gen uint32) {
	if len(h2c.streams) > 0 && gen-h2c.oldest >= h2UnansweredGens {
		oldest := gen
		for id, stream := range h2c.streams {
			switch {
			case !stream.responseSeen && gen-stream.gen >= h2UnansweredGens:
				delete(h2c.streams, id)
			case !stream.responseSeen && gen-stream.gen > gen-oldest:
				// answered streams stay: only the others bound the next look
				oldest = stream.gen
			}
		}
		h2c.oldest = oldest
		h2c.settleBudget()
	}
	if !h2c.small && len(h2c.streams) == 0 && gen-h2c.gen >= h2UnansweredGens {
		// late blocks of finished streams come within moments, not a minute
		h2c.streams = map[uint32]*h2StreamMeta{}
		h2c.completed = map[uint32]struct{}{}
		h2c.small = true
	}
}

// h2HeaderCapture is the header block a header event holds: the block the
// kernel appended to the event when it has one, else the inline capture.
func h2HeaderCapture(event *BPFHTTP2Info, block []byte) []byte {
	if len(block) > 0 {
		return block
	}
	var buf []byte
	switch event.Flags {
	case EventTypeKHTTP2RequestHeaders:
		buf = event.Data[:]
	case EventTypeKHTTP2ResponseHeaders:
		buf = event.RetData[:]
	}
	if event.Len >= 0 && event.Len < int32(len(buf)) {
		buf = buf[:event.Len]
	}
	return buf
}

// readHTTP2HeaderEvent decodes the header block of a header event in capture
// order. block is the whole block when the kernel appended it to the event,
// nil when the inline capture holds the block.
func readHTTP2HeaderEvent(parseContext *EBPFParseContext, event *BPFHTTP2Info, block []byte) error {
	if event.Len < 0 {
		return errors.New("invalid HTTP/2 record length")
	}

	connID := event.NewConnId
	if connID == 0 {
		return nil
	}
	newConn := event.HpackFlags&h2HpackNewConnection != 0
	h2c, known := parseContext.h2ConnAt(connID, newConn)
	if h2c == nil {
		return nil
	}
	h2c.gen, h2c.small = parseContext.h2sweep.gen, false
	if newConn && !known {
		h2c.fromStart = true
	}
	if !known {
		// the tables start here: what was dropped before predates them
		h2c.reqLost, h2c.respLost = event.ReqHpackLost, event.RespHpackLost
	}
	markH2DecodersUnreliable(h2c, event, true)
	// The fields before the cut of a truncated block still decode in order, but
	// the insertions after it are unseen: the request side counts them later
	// from the connection's :authority, tracking restarts after the block else.
	capture := h2HeaderCapture(event, block)
	truncated := !capturedHeaderBlockComplete(capture)
	if truncated {
		slog.Debug("h2 hpack reset", "reason", "truncated block", "flags", event.Flags, "conn", connID,
			"len", event.Len, "captured", len(capture))
	}
	// a stream is kept until it completes, so a kept stream is never a
	// completed one: the completed set is consulted only for the others
	stream := h2c.streams[event.StreamId]
	if stream == nil {
		if _, done := h2c.completed[event.StreamId]; done {
			// a late header block of a finished stream: decode it to keep the tables
			// in sync, but keep nothing for a stream that will not complete again
			stream = &h2StreamMeta{}
		} else {
			parseContext.h2sweep.tick(parseContext.h2c)
			stream = newH2Stream(h2c, event.StreamId)
			h2c.stamp(stream, parseContext.h2sweep.gen)
		}
	}

	flags := event.Flags
	if flags == EventTypeKHTTP2RequestHeaders && h2RequestCaptureIsResponse(h2c, event, capture) {
		// The kernel took a response block for a request (it lost the stream, e.g.
		// at trailers). Decoding it with the request table would insert response
		// fields there and shift every later index: route it to the response side.
		slog.Debug("h2 response block labelled request", "conn", connID, "stream", event.StreamId)
		flags = EventTypeKHTTP2ResponseHeaders
	}

	switch flags {
	case EventTypeKHTTP2RequestHeaders:
		stream.requestSeen = true
		span, tp, ignore, err := http2EventToSpanWithTP(parseContext, &pendingH2Event{event: event, capture: capture})
		h2c.noteRequestAuthority(span.RequestAuthority, truncated)
		if truncated {
			markH2RequestCut(h2c, event)
		}
		if err != nil {
			return err
		}
		if !ignore && !stream.requestOK {
			stream.request = h2RequestMeta{
				method:    span.Method,
				path:      span.Path,
				fullPath:  span.FullPath,
				host:      span.Host,
				hostPort:  span.HostPort,
				grpc:      h2SpanIsGRPC(span),
				authority: span.RequestAuthority,
				userAgent: span.UserAgent,
				tp:        tp,
			}
			stream.requestOK = true
		}
	case EventTypeKHTTP2ResponseHeaders:
		stream.responseSeen = true
		response := readResponseMetaBuf(parseContext, connID, capture, 0)
		if truncated {
			h2c.hdecRet.MarkUnreliable()
		}
		// the alias rides in trailers, after the block that set the status
		if !response.alias.IsValid() {
			response.alias = stream.response.alias
		}
		if response.ok {
			stream.response = response
		} else {
			stream.response.alias = response.alias
		}
	}
	return nil
}

// grpcMethodPath tells whether p is a gRPC method path, /package.Service/Method
// (the package is optional): the same as ^/[A-Za-z_][\w.]*/[A-Za-z_]\w*$.
func grpcMethodPath(p string) bool {
	if len(p) < 4 || p[0] != '/' {
		return false
	}
	service, method, ok := strings.Cut(p[1:], "/")
	if !ok || service == "" || method == "" {
		return false
	}
	if c := service[0]; !isAlpha(c) && c != '_' {
		return false
	}
	for i := 1; i < len(service); i++ {
		if c := service[i]; !isWord(c) && c != '.' {
			return false
		}
	}
	if c := method[0]; !isAlpha(c) && c != '_' {
		return false
	}
	for i := 1; i < len(method); i++ {
		if !isWord(method[i]) {
			return false
		}
	}
	return true
}

func isGRPCContentType(contentType string) bool {
	return strings.HasPrefix(contentType, "application/grpc")
}

// h2RequestIsGRPC tells a gRPC call from a plain HTTP/2 request. A gRPC call
// is always a POST to /package.Service/Method with content-type
// application/grpc*, and its response carries grpc-status. Upstream OBI took
// any plaintext request without a content-type for gRPC, but a GET never has
// a content-type: every request a proxy such as Envoy forwards to its backends
// over plaintext HTTP/2 came out as an unnamed "grpc" call.
func h2RequestIsGRPC(method, path, contentType string, responseGRPC, plaintext bool) bool {
	if responseGRPC || isGRPCContentType(contentType) {
		return true
	}
	if contentType != "" {
		return false // a non-gRPC content type
	}
	if method != "" && method != "POST" {
		return false // gRPC is always POST
	}
	// no content type: guess only for a plaintext request shaped like a gRPC method
	return plaintext && (path == "*" || grpcMethodPath(path))
}

func h2SpanIsGRPC(span request.Span) bool {
	return span.Type == request.EventTypeGRPC || span.Type == request.EventTypeGRPCClient
}

func http2FromBuffers(parseContext *EBPFParseContext, event *BPFHTTP2Info) (request.Span, bool, error) {
	if event.Len < 0 {
		return request.Span{}, true, errors.New("invalid HTTP/2 record length")
	}

	connID := event.NewConnId
	h2c, _ := parseContext.h2ConnAt(connID, event.StreamId == 0)
	if h2c == nil {
		return request.Span{}, true, nil
	}
	markH2DecodersUnreliable(h2c, event, false)
	if event.StreamId == 0 {
		return http2EventToSpan(parseContext, &pendingH2Event{
			event:    event,
			response: readResponseMeta(parseContext, connID, event, 0),
		})
	}
	stream := h2c.streams[event.StreamId]
	if stream == nil {
		// a kept stream has not completed: only the others can have
		if _, completed := h2c.completed[event.StreamId]; completed {
			return request.Span{}, true, nil
		}
	}
	if len(h2c.completed) >= maxCompletedH2Streams {
		clear(h2c.completed)
	}
	h2c.completed[event.StreamId] = struct{}{}
	if stream != nil {
		delete(h2c.streams, event.StreamId)
		h2c.settleBudget()
	}

	var response h2ResponseMeta
	if stream != nil && stream.responseSeen {
		response = stream.response
	} else {
		response = decodeOutOfOrder(h2c, func() h2ResponseMeta {
			return readResponseMeta(parseContext, connID, event, event.StreamId)
		})
	}

	if stream == nil || !stream.requestSeen {
		slog.Debug("h2 request block not seen in order", "conn", connID, "stream", event.StreamId,
			"type", event.Type, "streamKnown", stream != nil)
		type result struct {
			span   request.Span
			ignore bool
			err    error
		}
		r := decodeOutOfOrder(h2c, func() result {
			span, ignore, err := http2EventToSpan(parseContext, &pendingH2Event{event: event, response: response})
			return result{span, ignore, err}
		})
		return r.span, r.ignore, r.err
	}
	if !stream.requestOK {
		slog.Debug("h2 request block unparsed", "conn", connID, "stream", event.StreamId,
			"type", event.Type)
		stream.request = h2RequestMeta{
			path: "*",
			// unreadable request: the response decides; only with no usable
			// response either does plaintext still guess gRPC
			grpc: response.grpc || h2c.protocol == GRPC || (event.Ssl == 0 && !response.ok),
		}
	}

	cached := stream.request
	// the stream left the connection above and the span needs no more of it
	releaseH2Stream(stream)
	protocol := HTTP2
	status := response.status
	// A readable request decides for itself: one HTTP/2 connection can carry
	// gRPC calls and plain requests (a proxy multiplexes every route to a
	// backend on one upstream connection), so a gRPC call seen earlier on the
	// connection says nothing about this stream. The connection's protocol
	// only fills in for an unreadable request (cached.grpc above).
	if cached.grpc || response.grpc {
		protocol = GRPC
		status = http2grpcStatus(status)
	}

	peer := ""
	host := ""
	hostPort := int(event.ConnInfo.D_port)
	if event.ConnInfo.S_port != 0 || event.ConnInfo.D_port != 0 {
		source, target := (*BPFConnInfo)(unsafe.Pointer(&event.ConnInfo)).reqHostInfo()
		host = target
		peer = source
	} else {
		host = cached.host
		hostPort = cached.hostPort
	}
	span := http2InfoToSpan(
		event, cached.method, cached.path, cached.fullPath, peer, host, hostPort, status, protocol, cached.authority,
	)
	span.UserAgent = cached.userAgent
	applyH2WireContext(&span, cached.tp, response.alias)
	return span, false, nil
}

func ReadHTTP2HeaderEvent(parseContext *EBPFParseContext, record *ringbuf.Record, filter ServiceFilter) error {
	event, err := ReinterpretCast[BPFHTTP2Info](record.RawSample)
	if err != nil {
		return err
	}
	if !filter.ValidPID(app.PID(event.Pid.UserPid), event.Pid.Ns, PIDTypeKProbes) {
		return nil
	}
	return readHTTP2HeaderEvent(parseContext, event, h2AppendedHeaderBlock(record.RawSample))
}

// h2AppendedHeaderBlock is the header block the kernel appends to a header
// event record whose block does not fit the inline capture: the record bytes
// past the fixed event, nil when there are none. It aliases the record, so it
// is only valid while the record is being read.
func h2AppendedHeaderBlock(raw []byte) []byte {
	if fixed := int(unsafe.Sizeof(BPFHTTP2Info{})); len(raw) > fixed {
		return raw[fixed:]
	}
	return nil
}

func ReadHTTP2InfoIntoSpan(parseContext *EBPFParseContext, record *ringbuf.Record, filter ServiceFilter) (request.Span, bool, error) {
	event, err := ReinterpretCast[BPFHTTP2Info](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}

	if !filter.ValidPID(app.PID(event.Pid.UserPid), event.Pid.Ns, PIDTypeKProbes) {
		return request.Span{}, true, nil
	}

	return http2FromBuffers(parseContext, event)
}

type http2FrameType uint8

type frameHeader struct {
	Length   uint32
	Type     http2FrameType
	Flags    uint8
	Ignore   uint8
	StreamID uint32
}

const (
	FrameData         http2FrameType = 0x0
	FrameHeaders      http2FrameType = 0x1
	FramePriority     http2FrameType = 0x2
	FrameRSTStream    http2FrameType = 0x3
	FrameSettings     http2FrameType = 0x4
	FramePushPromise  http2FrameType = 0x5
	FramePing         http2FrameType = 0x6
	FrameGoAway       http2FrameType = 0x7
	FrameWindowUpdate http2FrameType = 0x8
	FrameContinuation http2FrameType = 0x9
)

const frameHeaderLen = 9

// maxPlausibleHTTP2FrameLen is a deliberately loose upper bound on HTTP/2
// frame payload length, chosen well above any realistic SETTINGS_MAX_FRAME_SIZE
// negotiation. Per RFC 7540 6.5.2 the spec default is 2^14 and the absolute
// maximum is 2^24 - 1; we pick 4 MiB so that eBPF captures starting after a
// peer has bumped the limit (e.g. gRPC streaming workloads) still pass the
// prefilter, while ~75% of random 24-bit length values are still rejected.
// Bump this if real traffic is dropped - false negatives are worse than
// false positives here, since the downstream parser rejects garbage anyway.
const maxPlausibleHTTP2FrameLen = 1 << 22

func readHTTP2Frame(buf []uint8, length int) (*frameHeader, bool) {
	if length < frameHeaderLen {
		return nil, false
	}

	// RFC 7540 4.1: the high bit of the stream-identifier word is reserved
	// and MUST be 0 when sent. Real HTTP/2 implementations set it to 0;
	// rejecting it filters ~50% of random byte sequences with one bit test.
	if buf[5]&0x80 != 0 {
		return nil, false
	}

	frame := frameHeader{
		Length:   (uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])),
		Type:     http2FrameType(buf[3]),
		Flags:    buf[4],
		StreamID: binary.BigEndian.Uint32(buf[5:]) & (1<<31 - 1),
	}

	if frame.Length == 0 || frame.Type > FrameContinuation {
		return nil, false
	}

	return &frame, true
}

func isHeadersFrame(frame *frameHeader) bool {
	return frame.Type == FrameHeaders && frame.StreamID != 0
}

func isInvalidFrame(frame *frameHeader) bool {
	return frame.Length == 0 && frame.Type == FrameData
}

// http2FlagsMask returns the bitmask of flag bits that have spec-defined
// semantics for the given frame type. RFC 7540 4.1 requires senders to leave
// all other flag bits zero (receivers MUST ignore them), so a non-zero bit
// outside this mask is a strong signal that the bytes did not come from a
// real HTTP/2 sender.
func http2FlagsMask(t http2FrameType) uint8 {
	switch t {
	case FrameData:
		return 0x09 // END_STREAM | PADDED
	case FrameHeaders:
		return 0x2D // END_STREAM | END_HEADERS | PADDED | PRIORITY
	case FrameSettings, FramePing:
		return 0x01 // ACK
	case FramePushPromise:
		return 0x0C // END_HEADERS | PADDED
	case FrameContinuation:
		return 0x04 // END_HEADERS
	case FramePriority, FrameRSTStream, FrameGoAway, FrameWindowUpdate:
		return 0x00 // no defined flags
	}
	return 0x00
}

// isPlausibleHTTP2Frame applies the per-frame-type stream-ID, payload-length
// and flag constraints from RFC 7540 6 + 4.1. Real HTTP/2 implementations
// cannot send frames that violate these rules, so we can safely abort the
// prefilter walk when a candidate frame fails them - almost no random byte
// sequence satisfies the fixed-length / stream-zero / known-flag rules.
func isPlausibleHTTP2Frame(fr *frameHeader) bool {
	// Reserved flag bits must be zero (4.1).
	if fr.Flags & ^http2FlagsMask(fr.Type) != 0 {
		return false
	}

	switch fr.Type {
	case FrameData, FrameHeaders, FramePushPromise, FrameContinuation:
		// 6.1 / 6.2 / 6.6 / 6.10: MUST be associated with a stream. Length
		// is capped by SETTINGS_MAX_FRAME_SIZE.
		return fr.StreamID != 0 && fr.Length <= maxPlausibleHTTP2FrameLen
	case FramePriority:
		// 6.3: stream-associated, length MUST be 5.
		return fr.StreamID != 0 && fr.Length == 5
	case FrameRSTStream:
		// 6.4: stream-associated, length MUST be 4.
		return fr.StreamID != 0 && fr.Length == 4
	case FrameSettings:
		// 6.5: MUST be on stream 0, length MUST be a multiple of 6 and
		// bounded by SETTINGS_MAX_FRAME_SIZE.
		return fr.StreamID == 0 && fr.Length%6 == 0 && fr.Length <= maxPlausibleHTTP2FrameLen
	case FramePing:
		// 6.7: MUST be on stream 0, length MUST be 8.
		return fr.StreamID == 0 && fr.Length == 8
	case FrameGoAway:
		// 6.8: MUST be on stream 0, length MUST be at least 8 and bounded
		// by SETTINGS_MAX_FRAME_SIZE.
		return fr.StreamID == 0 && fr.Length >= 8 && fr.Length <= maxPlausibleHTTP2FrameLen
	case FrameWindowUpdate:
		// 6.9: length MUST be 4; allowed on any stream.
		return fr.Length == 4
	}
	return false
}

func isLikelyHTTP2(data []uint8, eventLen int) bool {
	pos := 0
	l := min(eventLen, len(data))
	for range 8 {
		if pos > l-frameHeaderLen {
			break
		}

		fr, ok := readHTTP2Frame(data[pos:], l)
		if !ok {
			break
		}

		// A frame that violates the per-type spec rules cannot have come
		// from a real HTTP/2 sender; bail out of the walk so random bytes
		// can't accidentally land on a HEADERS frame later in the buffer.
		if !isPlausibleHTTP2Frame(fr) {
			break
		}

		if isHeadersFrame(fr) {
			return true
		}

		if isInvalidFrame(fr) {
			break
		}

		if pos < (l - int(fr.Length+frameHeaderLen)) {
			pos += int(fr.Length + frameHeaderLen)
			continue
		}

		break
	}

	return false
}

func isHTTP2(data *largebuf.LargeBuffer, eventLen int) bool {
	// Parsing HTTP2 frames with the Go HTTP2/gRPC parser is very expensive.
	// Therefore, we replicate some of our HTTP2 frame reader from eBPF here to
	// check if this payload even remotely looks like HTTP2/gRPC, e.g. we must
	// find a resonably looking HTTP "headers" frame.
	if !isLikelyHTTP2(data.UnsafeView(), eventLen) {
		return false
	}

	dataReader := data.NewReader()

	framer := http2.NewFramer(io.Discard, &dataReader)

	for {
		f, err := framer.ReadFrame()
		if err != nil {
			break
		}

		if ff, ok := f.(*http2.HeadersFrame); ok {
			return knownFrameKeys(framer, ff)
		}
	}

	return false
}

type h2Opening int

const (
	h2OpensUnknown  h2Opening = iota
	h2OpensRequest            // a request pseudo-header
	h2OpensStatus             // :status, a response
	h2OpensTrailers           // a regular header: trailers of either side
)

// h2CaptureOpening classifies the first field of a captured header block without
// changing the decoder. Pseudo-headers must open a block, so the first field
// tells a request from a response; a regular header opens trailers only. A
// W3C-shaped value under a name this decoder cannot resolve is a traceresponse.
func h2CaptureOpening(dec *bhpack.Decoder, capture []byte) h2Opening {
	frag, ok := firstHeadersFragment(capture)
	if !ok {
		return h2OpensUnknown
	}
	name, value, ok := dec.PeekFirstField(frag)
	switch {
	case !ok:
		return h2OpensUnknown
	case name == ":status":
		return h2OpensStatus
	case strings.HasPrefix(name, ":"):
		return h2OpensRequest
	case name != "":
		return h2OpensTrailers
	}
	if _, w3c := parseW3CValue(value); w3c {
		return h2OpensTrailers
	}
	return h2OpensUnknown
}

// answered reports whether the stream's response was seen or the stream is done.
func (h2c *h2Connection) answered(streamID uint32) bool {
	if stream := h2c.streams[streamID]; stream != nil {
		return stream.responseSeen
	}
	_, done := h2c.completed[streamID]
	return done
}

// h2RequestCaptureIsResponse reports whether a block the kernel labelled a
// request belongs to the response side. Response blocks open with :status.
// Trailers open with a regular header on either side. They are the response's
// after the stream's response, also when one process holds both ends of the
// connection and both sides have one event type. They are too when the kernel
// gave them the other side's event type, as it does when it lost the stream
// before its trailers arrived.
func h2RequestCaptureIsResponse(h2c *h2Connection, event *BPFHTTP2Info, capture []byte) bool {
	switch h2CaptureOpening(h2c.hdec, capture) {
	case h2OpensRequest:
		h2c.reqType, h2c.reqTypeKnown = event.Type, true
		return false
	case h2OpensStatus:
		return true
	case h2OpensTrailers:
		return h2c.answered(event.StreamId) || (h2c.reqTypeKnown && event.Type != h2c.reqType)
	}
	return false
}
