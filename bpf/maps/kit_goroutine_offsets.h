// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>

#include <pid/types/pid_info.h>

enum { k_max_kit_goroutine_processes = 1 << 12 };

// Meesho fork: Go processes built with the Meesho caller kit, keyed by
// {user_pid, ns} with host_pid zero (like pid_samplers). The value is the
// offset of the kit's trace field in the runtime's goroutine struct (g).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, k_max_kit_goroutine_processes);
    __type(key, pid_info_t);
    __type(value, u32);
    __uint(pinning, OBI_PIN_INTERNAL);
} kit_goroutine_offsets SEC(".maps");
