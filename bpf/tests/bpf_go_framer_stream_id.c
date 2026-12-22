// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// gotracer/go_common.h: (*Framer).WriteHeaders takes its stream id from the
// stack on amd64, where Go assigns the frame's parameters, whatever the
// registers hold. framer_headers_stream_id reads it from the frame the Framer
// has built, for the call to endWrite that follows.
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

    readable = true;
    unsigned char frame[] = {0, 0, 0, 1, 0x4, 0x80, 0, 0x10, 0x01, 0x88}; // HEADERS, reserved bit set, stream 4097
    struct {
        u64 before[3];
        u64 w[2]; // io.Writer
        unsigned char *wbuf;
        u64 wbuf_len, wbuf_cap;
    } framer = {.wbuf = frame, .wbuf_len = sizeof(frame), .wbuf_cap = sizeof(frame)};
    static off_table_t ot;
    ot.table[_framer_w_pos] = sizeof(framer.before);

    expect(framer_headers_stream_id(&ot, &framer) == 4097, "the built frame names its stream");
    frame[3] = 0;
    expect(framer_headers_stream_id(&ot, &framer) == 0, "a DATA frame is not a header block");
    frame[3] = 1;
    framer.wbuf = NULL;
    expect(framer_headers_stream_id(&ot, &framer) == 0, "no frame, no stream");
    expect(framer_headers_stream_id(&ot, NULL) == 0, "no framer, no stream");
    ot.table[_framer_w_pos] = (u64)-1;
    expect(framer_headers_stream_id(&ot, &framer) == 0, "an unknown layout gives no stream");

    printf("ok\n");
    return 0;
}
