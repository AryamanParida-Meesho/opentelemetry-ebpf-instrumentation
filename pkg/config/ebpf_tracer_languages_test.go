// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPropagatesForLanguage(t *testing.T) {
	all := EBPFTracer{ContextPropagation: ContextPropagationHeaders}
	assert.False(t, all.PropagationLanguageFiltered())
	assert.True(t, all.PropagatesHeadersFor("java"), "no restriction keeps upstream behaviour")
	assert.True(t, all.PropagatesHeadersFor("go"))

	goOnly := EBPFTracer{ContextPropagation: ContextPropagationHeaders, ContextPropagationLanguages: []string{" Go "}}
	assert.True(t, goOnly.PropagationLanguageFiltered())
	assert.True(t, goOnly.PropagatesHeadersFor("go"), "names match case- and space-insensitively")
	assert.False(t, goOnly.PropagatesHeadersFor("java"))
	assert.False(t, goOnly.PropagatesForLanguage(""), "an unknown language is never propagated for")

	disabled := EBPFTracer{ContextPropagation: ContextPropagationDisabled, ContextPropagationLanguages: []string{"go"}}
	assert.False(t, disabled.PropagatesHeadersFor("go"), "the language list never turns propagation on")
}
