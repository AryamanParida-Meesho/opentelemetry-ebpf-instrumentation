// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// gotracer/go_common.h: (*Framer).WriteHeaders takes its stream id from the
// stack on amd64, where Go assigns the frame's parameters, whatever the
// registers hold.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_framer_stream_id && bpf/tests/bpf_go_framer_stream_id

#define __TARGET_ARCH_x86

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static inline u32 bpf_get_prandom_u32(void) {
    return 0x5a5a5a5a;
}

static inline long bpf_loop(u32 nr_loops, void *cb, void *ctx, u64 flags) {
    return 0;
}

struct pt_regs {
    u64 bx;
    u64 sp;
};

struct super_block {
    u32 s_dev;
};

struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
};

struct mm_struct {
    struct file *exe_file;
};

#define GO_PARAM2(x) ((void *)(x)->bx)
#ifndef PT_REGS_SP
#define PT_REGS_SP(x) ((x)->sp)
#endif

static bool readable = true;

static long test_read_user(void *dst, u32 size, const void *src) {
    if (!readable) {
        return -14;
    }
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read_user test_read_user

#include <gotracer/go_common.h>

static void expect(bool ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

int main(void) {
    // what the function finds at its start: the return address, then HeadersFrameParam
    struct {
        u64 return_address;
        u32 stream_id;
        u32 padding;
        u64 block_fragment[3];
    } stack = {.return_address = 0x6e9e37, .stream_id = 4097, .padding = 0xffffffff};
    struct pt_regs regs = {.sp = (u64)&stack, .bx = 4097};

    expect(golang_stream_id(&regs) == 4097, "the stream id is the frame's first field");

    regs.bx = 4095;
    expect(golang_stream_id(&regs) == 4097, "another stream's id in BX changes nothing");

    regs.bx = 0xc000123456;
    expect(golang_stream_id(&regs) == 4097, "a pointer in BX changes nothing");

    readable = false;
    expect(golang_stream_id(&regs) == 0, "an unreadable stack gives no stream id");

    printf("ok\n");
    return 0;
}
