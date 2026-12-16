// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/h2_defs.h>

enum {
    // the memory a block is walked in holds this many bytes, a power of two
    k_h2_block_mem_size = 1 << 15,
    k_h2_block_mem_mask = k_h2_block_mem_size - 1,
    // fields walked in one header block; a block with more is not counted
    k_h2_block_fields_max = 256,

    k_hpack_indexed = 0x80,
    k_hpack_indexed_mask = 0x7f,
    k_hpack_incremental = 0x40,
    k_hpack_incremental_form = 0xc0,
    k_hpack_incremental_mask = 0x3f,
    k_hpack_literal_mask = 0x0f,
    k_hpack_string_mask = 0x7f,
    // continuation bytes read of one integer: lengths up to 2 MiB
    k_hpack_varint_bytes = 3,
};

typedef struct h2_block_walk {
    const unsigned char *mem;
    u32 pos;
    u32 end;
    u32 inserts;
    u32 bad;
} h2_block_walk_t;

static __always_inline u8 h2_walk_byte(h2_block_walk_t *w) {
    const u32 at = w->pos & k_h2_block_mem_mask;
    w->pos++;
    return w->mem[at];
}

// an integer whose first byte carries prefix_mask's bits of it (RFC 7541 5.1)
static __always_inline u32 h2_walk_varint(h2_block_walk_t *w, u8 first, u8 prefix_mask) {
    u32 value = first & prefix_mask;
    if (value < prefix_mask) {
        return value;
    }
    for (u8 i = 0; i < k_hpack_varint_bytes; i++) {
        const u8 b = h2_walk_byte(w);
        value += (u32)(b & k_hpack_string_mask) << (7 * i);
        if (!(b & k_hpack_int_more)) {
            return value;
        }
    }
    w->bad = 1;
    return 0;
}

static __always_inline void h2_walk_string(h2_block_walk_t *w) {
    const u8 first = h2_walk_byte(w);
    w->pos += h2_walk_varint(w, first, k_hpack_string_mask);
}

// steps over one field representation (RFC 7541 6)
static __always_inline int h2_walk_field(h2_block_walk_t *w) {
    if (w->bad || w->pos >= w->end) {
        return 1;
    }

    const u8 b = h2_walk_byte(w);
    if (b & k_hpack_indexed) {
        h2_walk_varint(w, b, k_hpack_indexed_mask);
        return 0;
    }
    if (h2_hpack_is_size_update(b)) {
        w->bad = 1; // it may evict entries, which a count cannot tell
        return 1;
    }

    const u8 inserts = (b & k_hpack_incremental_form) == k_hpack_incremental;
    const u32 name =
        h2_walk_varint(w, b, inserts ? k_hpack_incremental_mask : k_hpack_literal_mask);
    if (!name) {
        h2_walk_string(w);
    }
    h2_walk_string(w);
    w->inserts += inserts;
    return 0;
}

static int h2_walk_step(u32 i, void *ctx) {
    (void)i;
    h2_block_walk_t *w = ctx;
    return h2_walk_field(w);
}

// Counts the dynamic table entries a header block inserts. mem holds
// k_h2_block_mem_size bytes; the block's HEADERS frame starts at off, its
// header included, with held bytes of it there. ok is false, and the count 0,
// when the frame does not end the block, is not held whole, resizes the table,
// or does not parse. Needs bpf_loop.
static __always_inline u32 h2_block_inserts(const unsigned char *mem,
                                            u32 off,
                                            u32 frame_len,
                                            u8 frame_flags,
                                            u32 held,
                                            bool *ok) {
    *ok = false;
    if (!(frame_flags & k_h2_flag_end_headers) || frame_len + k_h2_frame_header_len > held) {
        return 0;
    }

    const u8 padded = (frame_flags & k_h2_flag_padded) != 0;
    const u32 payload = off + k_h2_frame_header_len;
    const u32 padding = padded ? mem[payload & k_h2_block_mem_mask] : 0;
    const u32 prefix = h2_hpack_prefix_len(frame_flags);
    if (prefix + padding > frame_len) {
        return 0;
    }

    h2_block_walk_t w = {
        .mem = mem,
        .pos = payload + prefix,
        .end = payload + frame_len - padding,
    };
    bpf_loop(k_h2_block_fields_max, h2_walk_step, &w, 0);
    if (w.bad || w.pos != w.end) {
        return 0;
    }
    *ok = true;
    return w.inserts;
}
