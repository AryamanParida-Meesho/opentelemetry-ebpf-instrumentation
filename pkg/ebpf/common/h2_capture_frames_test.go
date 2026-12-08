// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// framesRead describes every frame fr reads, up to and with its first error.
func framesRead(fr *http2.Framer) []string {
	var read []string
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return append(read, "error: "+err.Error())
		}
		switch f := f.(type) {
		case *http2.HeadersFrame:
			read = append(read, fmt.Sprintf("HEADERS %d end=%t %x", f.StreamID, f.HeadersEnded(), f.HeaderBlockFragment()))
		case *http2.ContinuationFrame:
			read = append(read, fmt.Sprintf("CONTINUATION %d end=%t %x", f.StreamID, f.HeadersEnded(), f.HeaderBlockFragment()))
		case *http2.DataFrame:
			read = append(read, fmt.Sprintf("DATA %d %x", f.StreamID, f.Data()))
		default:
			read = append(read, fmt.Sprintf("%v %d", f.Header().Type, f.Header().StreamID))
		}
	}
}

func readThrough(fr *http2.Framer) {
	for {
		if _, err := fr.ReadFrame(); err != nil {
			return
		}
	}
}

// Captures read one after another with one kept framer read as each reads with
// a framer of its own, whatever the capture before left behind.
func TestH2CaptureFramesReadAsNewFramers(t *testing.T) {
	var captures [][]byte
	for _, capture := range inPlaceCaptures(t) {
		for n := 0; n <= len(capture); n++ {
			captures = append(captures, capture[:n])
		}
	}
	rng := rand.New(rand.NewPCG(3, 5))
	var frames h2CaptureFrames
	for range 4 {
		rng.Shuffle(len(captures), func(i, j int) { captures[i], captures[j] = captures[j], captures[i] })
		for _, capture := range captures {
			want := framesRead(byteFramer(capture))
			require.Equal(t, want, framesRead(frames.framer(capture)), "% x", capture)
		}
	}
}

func TestH2CaptureFramesKeepTheFramer(t *testing.T) {
	captures := inPlaceCaptures(t)
	var frames h2CaptureFrames

	kept := frames.framer(captures["headers"])
	readThrough(kept)
	require.Same(t, kept, frames.framer(captures["continuations"]), "complete header blocks keep the framer")
	readThrough(kept)

	readThrough(frames.framer(captures["data after open block"]))
	renewed := frames.framer(captures["headers"])
	assert.NotSame(t, kept, renewed, "a header block left open gets the next capture a new framer")
	assert.Equal(t, framesRead(byteFramer(captures["headers"])), framesRead(renewed))

	capture := captures["continuations"]
	keptAllocs := testing.AllocsPerRun(100, func() { readThrough(frames.framer(capture)) })
	newAllocs := testing.AllocsPerRun(100, func() { readThrough(byteFramer(capture)) })
	assert.Less(t, keptAllocs, newAllocs)
}

func TestH2CaptureFramesTruncateLeavesTheCapture(t *testing.T) {
	capture := inPlaceCaptures(t)["headers"]
	var frames h2CaptureFrames
	for n := 0; n <= len(capture); n++ {
		cut := bytes.Clone(capture[:n])
		assert.Equal(t, truncateCapturedFrame(capture[:n]), frames.truncate(cut), "cut at %d", n)
		assert.Equal(t, capture[:n], cut, "the capture itself is never written, cut at %d", n)
	}

	short := capture[:len(capture)-5]
	assert.Zero(t, testing.AllocsPerRun(50, func() { frames.truncate(short) }),
		"a truncated copy reuses the kept buffer")
}
