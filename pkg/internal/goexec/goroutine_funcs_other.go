// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !amd64

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import "debug/elf"

func (*callScan) goroutineFuncs(*elf.File) []GoroutineFunc { return nil }
