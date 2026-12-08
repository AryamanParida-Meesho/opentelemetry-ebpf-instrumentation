// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"io"

	"golang.org/x/net/http2"
)

// h2MaxKeptFrameLen bounds the read buffer a kept framer holds on to: a capture
// with a longer frame gets a new framer for the next capture.
const h2MaxKeptFrameLen = 64 << 10

// h2CaptureFrames reads the frames of in-memory HTTP/2 header captures, one
// capture after another, with one framer and its read buffer. Between frames a
// framer remembers only a header block still waiting for its CONTINUATION. The
// frames it is handed are followed through that same check, and a capture that
// leaves a block open, or hands over a frame out of order or a long one, gets
// a new framer for the next capture.
// It belongs to one parse context and is used by its parse loop alone.
type h2CaptureFrames struct {
	fr   *http2.Framer
	data []byte
	off  int
	// next is the offset in data of the next frame to hand over
	next int
	// open is the stream of a header block handed over without its end
	open uint32
	// renew is set once the framer may hold state past this capture
	renew bool
	// cut is truncateCapturedFrameInto's copy of the capture being read
	cut []byte
}

// framer returns a framer reading data from its start. A framer it returned
// before reads data from now on.
func (c *h2CaptureFrames) framer(data []byte) *http2.Framer {
	if c.fr == nil || c.renew || c.open != 0 {
		c.fr = http2.NewFramer(io.Discard, c)
	}
	c.data, c.off, c.next, c.open, c.renew = data, 0, 0, 0, false
	return c.fr
}

// truncate is truncateCapturedFrame, writing its copy into a buffer kept for
// the next capture: valid until truncate is called again.
func (c *h2CaptureFrames) truncate(buf []byte) []byte {
	truncated := truncateCapturedFrameInto(c.cut, buf)
	if len(truncated) > 0 && len(buf) > 0 && &truncated[0] != &buf[0] {
		c.cut = truncated
	}
	return truncated
}

// Read hands the framer the capture, following each frame header it hands over.
func (c *h2CaptureFrames) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.off:])
	c.off += n
	for c.next+frameHeaderLen <= c.off {
		fh, _ := readFrameHeader(c.data[c.next:])
		c.next += frameHeaderLen + int(fh.Length)
		c.follow(fh)
	}
	return n, nil
}

// follow applies a frame header to the header block order the framer checks,
// as the framer does: on the header, before reading or parsing the payload.
// A frame the framer refuses, and a long one, renew it: past a refused header
// the framer reads its next header from where this one's payload starts, and a
// long frame sets the size of the read buffer a kept framer would hold.
func (c *h2CaptureFrames) follow(fh http2.FrameHeader) {
	if fh.Length > h2MaxKeptFrameLen {
		c.renew = true
	}
	endHeaders := fh.Flags.Has(http2.FlagHeadersEndHeaders)
	switch {
	case c.open != 0:
		if fh.Type != http2.FrameContinuation || fh.StreamID != c.open {
			c.renew = true
		} else if endHeaders {
			c.open = 0
		}
	case fh.Type == http2.FrameContinuation:
		c.renew = true
	case fh.Type == http2.FrameHeaders && !endHeaders:
		c.open = fh.StreamID
	}
}
