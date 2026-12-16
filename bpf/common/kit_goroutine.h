// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Meesho fork: the trace context a Go app built with the Meesho caller kit
// keeps in each goroutine. The kit adds, at build time, a 32-byte field at
// the end of the runtime's goroutine struct (g), sets it when the app starts
// serving a request and puts the old value back when it ends; a goroutine
// inherits the field from the goroutine that started it. In memory:
//
//   bytes 0-15   trace ID
//   bytes 16-23  span ID the request arrived with, or the one the kit made up
//   byte  24     0x4d while set
//   byte  25     trace flags
//   byte  26     layout version (1)
//
// Userspace finds the field's offset through a marker the kit puts in the
// binary and stores it per process in kit_goroutine_offsets.

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_core_read.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/scratch_mem.h>
#include <common/tp_info.h>
#include <common/trace_helpers.h>

#include <maps/kit_goroutine_offsets.h>

#include <pid/types/pid_info.h>

// Set by userspace only when it is enabled and the kernel has
// bpf_task_pt_regs (5.15+); unset, const-DCE drops the reader.
volatile const bool g_kit_goroutine_enabled = false;

enum {
    k_kit_goroutine_field_len = 32,
    k_kit_goroutine_span_at = 16,
    k_kit_goroutine_mark_at = 24,
    k_kit_goroutine_flags_at = 25,
    k_kit_goroutine_layout_at = 26,
    k_kit_goroutine_mark = 0x4d,
    k_kit_goroutine_layout = 1,
};

// the kit trace of the current call, off the stack of the protocol programs
SCRATCH_MEM_TYPED(kit_tp, tp_info_t);

enum bpf_func_id___kit {
    BPF_FUNC_task_pt_regs___kit = 175,
};

// Reads the kit trace of the goroutine making the current syscall into tp
// (trace_id, span_id, flags, ts = now); false when the process has no kit, the field is
// not set, or it cannot be read. The calling task is the thread running that
// goroutine: Go's internal ABI keeps the goroutine pointer in R14 on amd64 and
// R28 on arm64, and the runtime enters the kernel from ABIInternal code, so
// the task's saved user registers hold it.
static __always_inline bool kit_goroutine_trace(const pid_info_t *pid, tp_info_t *tp) {
    if (!g_kit_goroutine_enabled) {
        return false;
    }

    const pid_info_t key = {.user_pid = pid->user_pid, .ns = pid->ns};
    const u32 *offset = bpf_map_lookup_elem(&kit_goroutine_offsets, &key);
    if (!offset) {
        return false;
    }

    if (!bpf_core_enum_value_exists(enum bpf_func_id___kit, BPF_FUNC_task_pt_regs___kit)) {
        return false;
    }

    struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
    if (!regs) {
        return false;
    }

    u64 goroutine = 0;
#if defined(__TARGET_ARCH_x86)
    bpf_probe_read_kernel(&goroutine, sizeof(goroutine), &regs->r14);
#elif defined(__TARGET_ARCH_arm64)
    bpf_probe_read_kernel(
        &goroutine, sizeof(goroutine), (const void *)&((PT_REGS_ARM64 *)regs)->regs[28]);
#endif
    if (!goroutine) {
        return false;
    }

    unsigned char field[k_kit_goroutine_field_len];
    if (bpf_probe_read_user(field, sizeof(field), (const void *)(goroutine + *offset)) != 0) {
        return false;
    }

    if (field[k_kit_goroutine_mark_at] != k_kit_goroutine_mark ||
        field[k_kit_goroutine_layout_at] != k_kit_goroutine_layout) {
        return false;
    }

    __builtin_memcpy(tp->trace_id, field, TRACE_ID_SIZE_BYTES);
    __builtin_memcpy(tp->span_id, field + k_kit_goroutine_span_at, SPAN_ID_SIZE_BYTES);
    __builtin_memset(tp->parent_id, 0, sizeof(tp->parent_id));
    tp->flags = field[k_kit_goroutine_flags_at];
    // the call's own time: parent lookups check the parent is not stale
    tp->ts = bpf_ktime_get_ns();

    return valid_trace(tp->trace_id);
}
