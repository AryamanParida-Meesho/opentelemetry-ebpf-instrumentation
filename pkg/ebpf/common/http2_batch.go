// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"errors"
	"fmt"
	"unsafe"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

const (
	h2BatchHeaderLen = int(unsafe.Sizeof(BpfHttp2BatchT{}))
	h2BatchItemLen   = int(unsafe.Sizeof(BpfHttp2BatchItemT{}))
	h2BatchEndLen    = int(unsafe.Sizeof(BpfHttp2BatchEndT{}))
	h2BatchAlign     = 8 // k_http2_batch_align
)

// h2BatchScratch is what reading a batch reuses from one to the next.
type h2BatchScratch struct {
	event BPFHTTP2Info
	spans []request.Span
}

// ReadHTTP2BatchIntoSpan reads all that one send or read held of HTTP/2: its
// header blocks and the requests it finished, in the order their frames came.
// Each item is read as the event of its own it stands for. A batch can finish
// many requests: the last one is returned, the others are emitted.
func ReadHTTP2BatchIntoSpan(parseCtx *EBPFParseContext, record *ringbuf.Record, filter ServiceFilter) (request.Span, bool, error) {
	batch, err := ReinterpretCast[BpfHttp2BatchT](record.RawSample)
	if err != nil {
		return request.Span{}, true, err
	}
	items := record.RawSample[h2BatchHeaderLen:]
	if uint64(batch.Len) > uint64(len(items)) {
		return request.Span{}, true, errors.New("HTTP/2 batch runs past its record")
	}
	if !filter.ValidPID(app.PID(batch.Pid.UserPid), batch.Pid.Ns, PIDTypeKProbes) {
		return request.Span{}, true, nil
	}

	scratch := &parseCtx.h2batch
	scratch.spans = scratch.spans[:0]
	err = readHTTP2BatchItems(parseCtx, batch, items[:batch.Len])
	spans := scratch.spans
	last := len(spans) - 1
	if err != nil {
		last = len(spans) // what came before a broken item is good
	}
	if last > 0 {
		// the receiver keeps the slice
		parseCtx.emitExtraSpans(append([]request.Span(nil), spans[:last]...)...)
	}
	if err != nil || last < 0 {
		return request.Span{}, true, err
	}
	return spans[last], false, nil
}

func readHTTP2BatchItems(parseCtx *EBPFParseContext, batch *BpfHttp2BatchT, items []byte) error {
	scratch := &parseCtx.h2batch
	hpackFlags := batch.HpackFlags
	var errs error
	for len(items) > 0 {
		item, err := ReinterpretCast[BpfHttp2BatchItemT](items)
		if err != nil {
			return errors.Join(errs, err)
		}
		end := h2BatchItemLen + int(item.Len)
		if end > len(items) {
			return errors.Join(errs, errors.New("HTTP/2 batch item runs past its batch"))
		}
		payload := items[h2BatchItemLen:end]
		items = items[min((end+h2BatchAlign-1)&^(h2BatchAlign-1), len(items)):]

		event := &scratch.event
		*event = BPFHTTP2Info{}
		event.Flags = item.Kind
		event.Type = item.Type
		event.StreamId = item.StreamId
		event.Ssl = batch.Ssl
		event.Pid = batch.Pid
		event.NewConnId = batch.NewConnId
		event.HpackFlags = hpackFlags
		event.ReqHpackGen, event.RespHpackGen = batch.ReqHpackGen, batch.RespHpackGen
		event.ReqHpackLost, event.RespHpackLost = batch.ReqHpackLost, batch.RespHpackLost

		switch item.Kind {
		case EventTypeKHTTP2RequestHeaders, EventTypeKHTTP2ResponseHeaders:
			event.Len = int32(len(payload))
			if err := readHTTP2HeaderEvent(parseCtx, event, payload); err != nil {
				errs = errors.Join(errs, err)
			}
			hpackFlags &^= h2HpackNewConnection // the first block alone opens it
		case EventTypeKHTTP2:
			span, ignore, err := readHTTP2BatchEnd(parseCtx, event, payload)
			if err != nil {
				errs = errors.Join(errs, err)
			} else if !ignore {
				scratch.spans = append(scratch.spans, span)
			}
		default:
			errs = errors.Join(errs, fmt.Errorf("unknown HTTP/2 batch item %d", item.Kind))
		}
	}
	return errs
}

// readHTTP2BatchEnd reads a finished request: how it went, then its HEADERS
// frame as far as it was captured.
func readHTTP2BatchEnd(parseCtx *EBPFParseContext, event *BPFHTTP2Info, payload []byte) (request.Span, bool, error) {
	end, err := ReinterpretCast[BpfHttp2BatchEndT](payload)
	if err != nil {
		return request.Span{}, true, err
	}
	event.ConnInfo = end.ConnInfo
	event.Len = int32(end.Len)
	event.StartMonotimeNs = end.StartMonotimeNs
	event.EndMonotimeNs = end.EndMonotimeNs
	event.Tp = end.Tp
	event.ParentStatus = end.ParentStatus
	copy(event.Data[:], payload[h2BatchEndLen:])
	return http2FromBuffers(parseCtx, event)
}
