// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_builtins.h>

#include <common/h2_defs.h>
#include <common/large_buffers.h>

enum {
    // a block is walked where it lies, in the large buffer scratch
    k_h2_block_mem_mask = k_large_buf_max_size - 1,
    // steps taken in one header block, a byte each, string contents skipped: a
    // field takes one to twelve. A block that needs more is not counted.
    k_h2_block_steps_max = 1024,

    k_hpack_indexed = 0x80,
    k_hpack_indexed_mask = 0x7f,
    k_hpack_incremental = 0x40,
    k_hpack_incremental_form = 0xc0,
    k_hpack_incremental_mask = 0x3f,
    k_hpack_literal_mask = 0x0f,
    k_hpack_string_mask = 0x7f,
    // continuation bytes read of one integer, 7 bits each: lengths up to 2 MiB
    k_hpack_varint_bits = 3 * 7,
};

// what the integer being read is
enum h2_walk_int : u8 {
    k_h2_walk_index,   // of a whole field in the table
    k_h2_walk_name,    // the index of a literal field's name, 0 when it is spelled out
    k_h2_walk_str_len, // the length of a name or a value
};

// Lives at the end of the large buffer scratch. The verifier tracks neither map
// memory nor, this way, anything on the stack: every step looks the same to it,
// and so does the program after the walk, so it checks each of them once.
typedef struct h2_block_walk {
    u32 pos;
    u32 end;
    u32 inserts;
    u32 value;   // of the integer being read
    u8 shift;    // of its next continuation byte
    u8 in_int;   // whether the next byte continues it
    u8 reading;  // h2_walk_int
    u8 strings;  // left to read in the field
    u8 bad;
    u8 _pad[3];
} h2_block_walk_t;

enum {
    k_h2_block_walk_off = k_large_buf_max_size - sizeof(h2_block_walk_t),
};

static __always_inline h2_block_walk_t *h2_block_walk_at(unsigned char *mem) {
    return (h2_block_walk_t *)(mem + k_h2_block_walk_off);
}

static __always_inline void h2_walk_int_done(h2_block_walk_t *w) {
    w->in_int = 0;
    if (w->reading == k_h2_walk_name) {
        w->strings = w->value ? 1 : 2;
    } else if (w->reading == k_h2_walk_str_len) {
        w->pos += w->value;
        w->strings--;
    }
}

// The byte that starts an integer says what it is and carries its first bits
// (RFC 7541 5.1, 6). Returns the mask of those bits, 0 when the block cannot be
// counted.
static __always_inline u8 h2_walk_int_start(h2_block_walk_t *w, u8 b) {
    if (w->strings) {
        w->reading = k_h2_walk_str_len;
        return k_hpack_string_mask;
    }
    if (b & k_hpack_indexed) {
        w->reading = k_h2_walk_index;
        return k_hpack_indexed_mask;
    }
    if (h2_hpack_is_size_update(b)) {
        return 0; // it may evict entries, which a count cannot tell
    }
    w->reading = k_h2_walk_name;
    if ((b & k_hpack_incremental_form) == k_hpack_incremental) {
        w->inserts++;
        return k_hpack_incremental_mask;
    }
    return k_hpack_literal_mask;
}

static int h2_walk_step(u32 i, void *ctx) {
    (void)i;
    (void)ctx;
    unsigned char *mem = tcp_large_buffers_mem();
    if (!mem) {
        return 1;
    }
    h2_block_walk_t *w = h2_block_walk_at(mem);
    const u32 pos = w->pos;
    if (pos >= w->end) {
        return 1;
    }
    const u8 b = mem[pos & k_h2_block_mem_mask];
    w->pos = pos + 1;

    if (w->in_int) {
        const u8 shift = w->shift & 31;
        w->value += (u32)(b & k_hpack_string_mask) << shift;
        if (!(b & k_hpack_int_more)) {
            h2_walk_int_done(w);
            return 0;
        }
        w->shift = shift + 7;
        w->bad = w->shift >= k_hpack_varint_bits;
        return w->bad;
    }

    const u8 mask = h2_walk_int_start(w, b);
    if (!mask) {
        w->bad = 1;
        return 1;
    }
    w->value = b & mask;
    if (w->value == mask) {
        w->in_int = 1;
        w->shift = 0;
        return 0;
    }
    h2_walk_int_done(w);
    return 0;
}

// Counts the dynamic table entries a header block inserts. mem is the large
// buffer scratch, free from k_h2_block_walk_off on; the block's HEADERS frame
// starts at off, its header included, with held bytes of it there. ok is false,
// and the count 0, when the frame does not end the block, is not held whole,
// resizes the table, or does not parse. Needs bpf_loop.
static __always_inline u32 h2_block_inserts(unsigned char *mem,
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

    h2_block_walk_t *w = h2_block_walk_at(mem);
    bpf_memset(w, 0, sizeof(*w));
    w->pos = payload + prefix;
    w->end = payload + frame_len - padding;

    bpf_loop(k_h2_block_steps_max, h2_walk_step, NULL, 0);
    if (w->bad || w->in_int || w->strings || w->pos != w->end) {
        return 0;
    }
    *ok = true;
    return w->inserts;
}
