// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
)

type keyRecord struct {
	a, b   *string
	n      *int64
	flag   *bool
	extras []attribute.KeyValue
}

func keyRecordExpirer(t *testing.T) *Expirer[*keyRecord, *removedMetric, int64] {
	return NewExpirer[*keyRecord, *removedMetric, int64](
		t.Context(), &removedMetric{}, []attributes.Field[*keyRecord, attribute.KeyValue]{
			{Get: func(r *keyRecord) attribute.KeyValue {
				if r.a == nil {
					return attribute.KeyValue{}
				}
				return attribute.String("a", *r.a)
			}},
			{Get: func(r *keyRecord) attribute.KeyValue {
				if r.b == nil {
					return attribute.KeyValue{}
				}
				return attribute.String("b", *r.b)
			}},
			{Get: func(r *keyRecord) attribute.KeyValue {
				if r.n == nil {
					return attribute.KeyValue{}
				}
				return attribute.Int64("n", *r.n)
			}},
			{Get: func(r *keyRecord) attribute.KeyValue {
				if r.flag == nil {
					return attribute.KeyValue{}
				}
				return attribute.Bool("flag", *r.flag)
			}},
		}, func() time.Time { return time.Unix(100, 0) }, time.Hour,
	)
}

// Two records share a key exactly when they share an attribute set.
func TestRecordKeySharedOnlyBySameAttributes(t *testing.T) {
	strs := []*string{nil, ptrTo(""), ptrTo("a"), ptrTo("1:a"), ptrTo("a\x00"), ptrTo("\xff\xfe"), ptrTo("\xef\xbf\xbd"), ptrTo(string(make([]byte, 300)))}
	nums := []*int64{nil, ptrTo(int64(0)), ptrTo(int64(-1)), ptrTo(int64(1)), ptrTo(int64(300)), ptrTo(int64(-300))}
	flags := []*bool{nil, ptrTo(false), ptrTo(true)}
	extras := [][]attribute.KeyValue{
		nil,
		{attribute.String("x", "a")},
		{attribute.String("y", "a")},
		{attribute.String("x", "")},
		{attribute.String("x", "a"), attribute.String("y", "a")},
		{attribute.Int64("x", 1)},
		{attribute.String("x", "1")},
	}

	exp := keyRecordExpirer(t)
	keys := map[string]attribute.Distinct{}
	sets := map[attribute.Distinct]string{}
	for _, a := range strs {
		for _, b := range strs[:4] {
			for _, n := range nums {
				for _, f := range flags {
					for _, x := range extras {
						r := &keyRecord{a: a, b: b, n: n, flag: f, extras: x}
						key := string(exp.appendRecordKey(nil, r, r.extras, true))
						attrs := attribute.NewSet(exp.recordAttributes(r, r.extras...)...)
						set := attrs.Equivalent()
						if seen, ok := keys[key]; ok {
							require.Equal(t, seen, set, "one key for two attribute sets: %+v", r)
						}
						if seen, ok := sets[set]; ok {
							require.Equal(t, seen, key, "two keys for one attribute set: %+v", r)
						}
						keys[key], sets[set] = set, key
					}
				}
			}
		}
	}
	require.Len(t, keys, len(sets))
}

func TestForRecordReturnsTheRecordsAttributeSet(t *testing.T) {
	exp := keyRecordExpirer(t)
	r1 := &keyRecord{a: ptrTo("x"), n: ptrTo(int64(200))}
	r2 := &keyRecord{b: ptrTo("x"), n: ptrTo(int64(200))}
	_, s1 := exp.ForRecord(r1)
	_, s2 := exp.ForRecord(r2)
	_, again := exp.ForRecord(&keyRecord{a: ptrTo("x"), n: ptrTo(int64(200))})
	require.Equal(t, attribute.NewSet(attribute.String("a", "x"), attribute.Int64("n", 200)), s1)
	require.Equal(t, attribute.NewSet(attribute.String("b", "x"), attribute.Int64("n", 200)), s2)
	require.Equal(t, s1, again)
}

func ptrTo[T any](v T) *T { return &v }

// A record is counted under the set of its sanitized attributes, however it
// was keyed when looked up: records with bytes that are not valid UTF-8 share
// a series with the record their sanitized values name, and never with one
// whose values differ once sanitized.
func TestForRecordSanitizesWhatItLooksUp(t *testing.T) {
	strs := []string{"ab", "a\xffb", "a\ufffdb", "\xff", "", "\ufffd"}
	slices := [][]string{nil, {"ab"}, {"a\xffb"}, {"a\ufffdb"}, {"\xff"}, {"\ufffd"}}
	type rec struct {
		a     string
		extra []attribute.KeyValue
	}
	var recs []rec
	for _, a := range strs {
		for _, sl := range slices {
			var extra []attribute.KeyValue
			if sl != nil {
				extra = []attribute.KeyValue{attribute.StringSlice("x", sl)}
			}
			recs = append(recs, rec{a: a, extra: extra})
		}
	}
	exp := keyRecordExpirer(t)
	// every order of first sight: each record looked up after each other one
	for _, first := range recs {
		for _, r := range recs {
			for _, rr := range []rec{first, r} {
				kr := &keyRecord{a: ptrTo(rr.a), extras: rr.extra}
				_, got := exp.ForRecord(kr, rr.extra...)
				want := attribute.NewSet(exp.recordAttributes(kr, rr.extra...)...)
				require.Equal(t, want.Equivalent(), got.Equivalent(), "record %q %v", rr.a, rr.extra)
			}
		}
	}
	wantSets := map[attribute.Distinct]struct{}{}
	for _, r := range recs {
		kr := &keyRecord{a: ptrTo(r.a), extras: r.extra}
		set := attribute.NewSet(exp.recordAttributes(kr, r.extra...)...)
		wantSets[set.Equivalent()] = struct{}{}
	}
	require.Len(t, exp.entries.All(), len(wantSets), "one entry per sanitized attribute set")
}
