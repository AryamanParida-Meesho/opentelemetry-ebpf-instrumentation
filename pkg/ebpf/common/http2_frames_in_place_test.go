// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// framerHeaderBlockComplete is capturedHeaderBlockComplete read with an
// http2.Framer only, the reference for the in-place read.
func framerHeaderBlockComplete(buf []byte) bool {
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

// framerFirstHeadersFragment is firstHeadersFragment read with an http2.Framer.
func framerFirstHeadersFragment(buf []byte) ([]byte, bool) {
	frame, err := byteFramer(truncateCapturedFrame(buf)).ReadFrame()
	if err != nil {
		return nil, false
	}
	headers, ok := frame.(*http2.HeadersFrame)
	if !ok {
		return nil, false
	}
	return headers.HeaderBlockFragment(), true
}

// inPlaceCaptures are header captures of every shape the in-place read handles,
// and a few it leaves to the Framer.
func inPlaceCaptures(t *testing.T) map[string][]byte {
	block := bytes.Repeat([]byte("hpack-block-"), 12)
	captures := map[string][]byte{}
	write := func(name string, frames func(fr *http2.Framer)) {
		var buf bytes.Buffer
		fr := http2.NewFramer(&buf, nil)
		frames(fr)
		captures[name] = buf.Bytes()
	}
	headers := func(fr *http2.Framer, p http2.HeadersFrameParam) {
		require.NoError(t, fr.WriteHeaders(p))
	}
	write("headers", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true})
	})
	write("padded", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 3, BlockFragment: block, EndHeaders: true, PadLength: 7})
	})
	write("priority", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 5, BlockFragment: block, EndHeaders: true,
			Priority: http2.PriorityParam{StreamDep: 1, Weight: 9}})
	})
	write("padded priority", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 7, BlockFragment: block, EndHeaders: true, PadLength: 3,
			Priority: http2.PriorityParam{StreamDep: 1, Exclusive: true, Weight: 200}})
	})
	write("continuations", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 9, BlockFragment: block[:40], PadLength: 2})
		require.NoError(t, fr.WriteContinuation(9, false, block[40:90]))
		require.NoError(t, fr.WriteContinuation(9, true, block[90:]))
	})
	write("continuation of another stream", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 11, BlockFragment: block[:40]})
		require.NoError(t, fr.WriteContinuation(13, true, block[40:]))
	})
	write("data after open block", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 15, BlockFragment: block[:40]})
		require.NoError(t, fr.WriteData(15, false, block[40:]))
	})
	write("headers after open block", func(fr *http2.Framer) {
		headers(fr, http2.HeadersFrameParam{StreamID: 17, BlockFragment: block[:40]})
		headers(fr, http2.HeadersFrameParam{StreamID: 17, BlockFragment: block[40:], EndHeaders: true})
	})
	write("continuation first", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteContinuation(19, true, block))
	})
	write("data first", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteData(21, false, block[:30]))
		headers(fr, http2.HeadersFrameParam{StreamID: 21, BlockFragment: block, EndHeaders: true})
	})
	write("settings first", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteSettings(http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096}))
		headers(fr, http2.HeadersFrameParam{StreamID: 23, BlockFragment: block, EndHeaders: true})
	})
	write("headers on stream 0", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteRawFrame(http2.FrameHeaders, http2.FlagHeadersEndHeaders, 0, block))
	})
	write("pad longer than frame", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteRawFrame(http2.FrameHeaders, http2.FlagHeadersEndHeaders|http2.FlagHeadersPadded,
			25, append([]byte{200}, block[:20]...)))
	})
	write("priority short", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteRawFrame(http2.FrameHeaders, http2.FlagHeadersEndHeaders|http2.FlagHeadersPriority,
			27, []byte{0, 0, 1}))
	})
	write("empty headers", func(fr *http2.Framer) {
		require.NoError(t, fr.WriteRawFrame(http2.FrameHeaders, http2.FlagHeadersEndHeaders, 29, nil))
	})
	return captures
}

func requireInPlaceReadsAsFramer(t *testing.T, name string, buf []byte) {
	t.Helper()
	require.Equal(t, framerHeaderBlockComplete(buf), capturedHeaderBlockComplete(buf),
		"%s: header block complete, %d bytes % x", name, len(buf), buf)
	wantFrag, wantOK := framerFirstHeadersFragment(buf)
	frag, ok := firstHeadersFragment(buf)
	require.Equal(t, wantOK, ok, "%s: first fragment read, %d bytes % x", name, len(buf), buf)
	// an empty fragment is nil from the Framer, empty in place
	require.Equal(t, string(wantFrag), string(frag), "%s: first fragment, %d bytes % x", name, len(buf), buf)
}

// The in-place reads give what the Framer gives on every capture, cut at every
// length, and on random corruptions of them.
func TestHeaderFramesReadInPlaceAsFramer(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	for name, capture := range inPlaceCaptures(t) {
		for n := 0; n <= len(capture); n++ {
			requireInPlaceReadsAsFramer(t, name, capture[:n])
		}
		for range 2000 {
			corrupt := bytes.Clone(capture[:rng.IntN(len(capture)+1)])
			for range 1 + rng.IntN(3) {
				if len(corrupt) == 0 {
					break
				}
				// mostly the frame header bytes, where the read decides
				at := rng.IntN(min(len(corrupt), 2*frameHeaderLen+2))
				if rng.IntN(4) == 0 {
					at = rng.IntN(len(corrupt))
				}
				corrupt[at] = byte(rng.IntN(256))
			}
			requireInPlaceReadsAsFramer(t, name+" corrupted", corrupt)
		}
	}
}

// A capture that opens with a header frame is read without a Framer.
func TestHeaderFramesReadInPlace(t *testing.T) {
	for name, capture := range inPlaceCaptures(t) {
		fh, err := readFrameHeader(capture)
		require.NoError(t, err)
		_, read := headerFramesComplete(capture)
		require.Equal(t, fh.Type == http2.FrameHeaders || fh.Type == http2.FrameContinuation, read, name)
	}
}
