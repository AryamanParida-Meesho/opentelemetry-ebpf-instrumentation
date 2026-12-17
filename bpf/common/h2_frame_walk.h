// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/utils.h>

#include <common/h2_defs.h>

// Walks every HTTP/2 frame of one send or read, of any size and in any number of
// pieces: 9 bytes of frame header say what a frame is and how long it is, so a
// body costs one step to skip. Needs bpf_loop.
//
// All of its state lives in map memory. The verifier does not track that, so
// every step looks the same to it and it checks the step once.

enum {
    // a frame header may come in two reads: up to 8 bytes of it, then up to 9
    k_h2_walk_hdr_size = 24,
    // steps of one round: a frame takes one or two, a piece of the send one more
    k_h2_walk_steps_max = 1 << 14,
    // the most one step copies of a header block
    k_h2_walk_piece_max = 8192,
    // requests begun in one round
    k_h2_walk_starts_max = 128,
    k_h2_walk_starts_mask = k_h2_walk_starts_max - 1,
};

// what the next bytes of the send are
enum h2_walk_mode : u8 {
    k_h2_walk_mode_header, // a frame header
    k_h2_walk_mode_frame,  // none: a frame header is read and waits for its handling
    k_h2_walk_mode_block,  // a header block, copied
    k_h2_walk_mode_skip,   // the rest of a frame, skipped
};

// what header blocks of unknown streams are, in one direction of a connection
enum h2_walk_role : u8 {
    k_h2_walk_role_unknown,
    k_h2_walk_role_requests,
    k_h2_walk_role_responses,
};

// what a handler tells the walk
enum h2_walk_verdict : u8 {
    k_h2_walk_go,
    k_h2_walk_pause, // ends the round, the next one goes on from here
};

// A request that begins in the send
typedef struct h2_walk_start {
    u32 stream_id;
    u32 len;  // bytes of the send from its HEADERS frame on
    u16 off;  // its HEADERS frame in the batch
    u16 held; // bytes of it there
} h2_walk_start_t;

typedef struct h2_walk {
    // where the bytes come from: the piece being read, the one after it, and
    // the iovec array the rest comes from
    u64 seg;
    u64 next;
    u64 iov;
    u32 seg_left;
    u32 next_left;
    u32 iov_segs;
    u32 iov_at;
    u32 drop; // bytes at the start of the iovec already walked
    u32 left; // bytes of the send still to walk

    // the frame being read
    u32 want; // bytes the mode still needs
    u32 have; // bytes of the frame header read
    u32 frame_len;
    u32 frame_stream;
    u8 frame_type;
    u8 frame_flags;
    u8 mode;
    u8 bad; // the bytes are not where a frame starts, or cannot be read

    // the batch being filled
    u32 used;
    u32 item; // offset of the open item, 0 when none is
    u32 rest; // bytes of the frame the item has no room for
    u8 item_start;
    u8 item_ends;
    u8 paused;
    u8 flow;
    u32 open_stream; // the last response whose headers are here and whose end is not

    // per round
    u32 starts;
    u32 next_start;

    // of the send
    u32 end_seq;
    u32 unread; // bytes past the ones that can be read
    u8 direction;
    u8 tracked; // whether the next send is known to follow this one
    u8 poison;  // tables userspace cannot follow past this round
    u8 role;    // enum h2_walk_role
    u8 _pad[4];

    unsigned char hdr[k_h2_walk_hdr_size];
    h2_walk_start_t start[k_h2_walk_starts_max];
} h2_walk_t;

// Whether a header block opens with :status, as every response's does and no
// request's: pseudo-header fields come first. Trailers have none.
static __always_inline bool h2_block_opens_response(u8 first) {
    const u8 k_status_first = 8; // the static table's entries for :status
    const u8 k_status_last = 14;
    // indexed, or a literal with an indexed name of any of the three kinds
    const u8 index = first & 0x80 ? first & 0x7f : first & 0x40 ? first & 0x3f : first & 0x0f;
    return (first & 0xe0) != 0x20 && index >= k_status_first && index <= k_status_last;
}

static __always_inline void h2_walk_next_frame(h2_walk_t *w) {
    w->mode = k_h2_walk_mode_header;
    w->want = k_h2_frame_header_len;
    w->have = 0;
}

static __always_inline void h2_walk_skip(h2_walk_t *w, u32 len) {
    if (!len) {
        h2_walk_next_frame(w);
        return;
    }
    w->mode = k_h2_walk_mode_skip;
    w->want = len;
}

// Moves on to the next piece of the send. Returns 1 when there is none.
static __always_inline int h2_walk_next_seg(h2_walk_t *w) {
    if (w->next_left) {
        w->seg = w->next;
        w->seg_left = w->next_left;
        w->next_left = 0;
        return 0;
    }

    const u32 at = w->iov_at;
    if (at >= w->iov_segs) {
        w->bad = 1;
        return 1;
    }
    w->iov_at = at + 1;

    struct iovec vec = {};
    if (bpf_probe_read_kernel(&vec, sizeof(vec), &((const struct iovec *)w->iov)[at]) != 0) {
        w->bad = 1;
        return 1;
    }
    u64 len = vec.iov_len;
    const u32 drop = w->drop;
    if (drop) {
        const u32 skipped = len < drop ? (u32)len : drop;
        w->drop = drop - skipped;
        len -= skipped;
        vec.iov_base += skipped;
    }
    // the send may end before the iovec does
    w->seg_left = len < w->left ? (u32)len : w->left;
    w->seg = (u64)vec.iov_base;
    return 0;
}

// Whether a frame header can be one. Bytes of a body rarely pass: a walk that
// lost its place stops here instead of reading them as headers.
static __always_inline bool
h2_walk_frame_valid(u32 len, u8 type, u8 flags, u8 reserved, u32 stream_id) {
    if (reserved) {
        return false;
    }
    switch (type) {
    case k_h2_frame_data:
        return stream_id && !(flags & ~(u8)(k_h2_flag_end_stream | k_h2_flag_padded));
    case k_h2_frame_headers:
        return stream_id && !(flags & ~(u8)(k_h2_flag_end_stream | k_h2_flag_end_headers |
                                            k_h2_flag_padded | k_h2_flag_priority));
    case k_h2_frame_priority:
        return stream_id && len == k_h2_priority_payload_len;
    case k_h2_frame_rst_stream:
        return stream_id && len == k_h2_rst_stream_payload_len;
    case k_h2_frame_settings:
        return !stream_id && !(len % k_h2_settings_entry_len);
    case k_h2_frame_push_promise:
        return stream_id && len >= k_h2_push_promise_min_payload_len;
    case k_h2_frame_ping:
        return !stream_id && len == k_h2_ping_payload_len;
    case k_h2_frame_goaway:
        return !stream_id && len >= k_h2_goaway_min_payload_len;
    case k_h2_frame_window_update:
        return len == k_h2_window_update_payload_len;
    case k_h2_frame_continuation:
        return stream_id && !(flags & ~(u8)k_h2_flag_end_headers);
    default:
        return type <= k_h2_max_extension_frame;
    }
}

static __always_inline bool h2_walk_read_frame_header(h2_walk_t *w) {
    const unsigned char *h = w->hdr;
    w->frame_len = h2_frame_payload_len(h);
    w->frame_type = h[3];
    w->frame_flags = h[4];
    w->frame_stream = ((u32)(h[5] & ~(u8)k_h2_reserved_bit_mask) << 24) | ((u32)h[6] << 16) |
                      ((u32)h[7] << 8) | (u32)h[8];
    return h2_walk_frame_valid(w->frame_len,
                               w->frame_type,
                               w->frame_flags,
                               h[5] & k_h2_reserved_bit_mask,
                               w->frame_stream);
}

// What to do with a frame whose header is read. Leaves the mode the payload
// needs, or asks for a pause with the mode unchanged to be called again.
static __always_inline u8 h2_walk_on_frame(h2_walk_t *w, unsigned char *mem);
// What to do once the payload of a HEADERS or CONTINUATION frame is copied.
static __always_inline u8 h2_walk_on_block(h2_walk_t *w, unsigned char *mem);
static __always_inline h2_walk_t *h2_walk_state(void);
static __always_inline unsigned char *h2_walk_batch(void);

// One step: a frame header, a piece of a block, a skip, or a change of piece.
static int h2_frame_walk_step(u32 i, void *ctx) {
    (void)i;
    (void)ctx;
    h2_walk_t *w = h2_walk_state();
    unsigned char *mem = h2_walk_batch();
    if (!w || !mem) {
        return 1;
    }

    if (w->mode == k_h2_walk_mode_frame) {
        if (h2_walk_on_frame(w, mem) == k_h2_walk_pause) {
            w->paused = 1;
            return 1;
        }
        return 0;
    }

    if (!w->left) {
        return 1;
    }
    const u32 seg_left = w->seg_left;
    if (!seg_left) {
        return h2_walk_next_seg(w);
    }

    const void *src = (const void *)w->seg;
    const u32 want = w->want;
    u32 n = want < seg_left ? want : seg_left;
    if (w->mode == k_h2_walk_mode_header) {
        u32 have = w->have;
        bpf_clamp_umax(n, k_h2_frame_header_len);
        bpf_clamp_umax(have, k_h2_frame_header_len - 1);
        // have + n is never more than a frame header
        if (bpf_probe_read(&w->hdr[have], n, src) != 0) {
            w->bad = 1;
            return 1;
        }
        w->have += n;
    } else if (w->mode == k_h2_walk_mode_block) {
        u32 at = w->used;
        bpf_clamp_umax(n, k_h2_walk_piece_max);
        bpf_clamp_umax(at, k_h2_walk_batch_off_max);
        if (bpf_probe_read(&mem[at], n, src) != 0) {
            w->bad = 1;
            return 1;
        }
        w->used = at + n;
    }
    w->seg += n;
    w->seg_left = seg_left - n;
    w->left -= n;
    w->want = want - n;
    if (w->want) {
        return 0;
    }

    if (w->mode == k_h2_walk_mode_header) {
        if (!h2_walk_read_frame_header(w)) {
            w->bad = 1;
            return 1;
        }
        w->mode = k_h2_walk_mode_frame;
    } else if (w->mode == k_h2_walk_mode_block) {
        if (h2_walk_on_block(w, mem) == k_h2_walk_pause) {
            w->paused = 1;
            return 1;
        }
    } else {
        h2_walk_next_frame(w);
    }
    return 0;
}
