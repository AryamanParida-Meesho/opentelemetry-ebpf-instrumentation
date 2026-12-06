// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/h2_defs.h>

enum {
    // The longest header block a header event carries whole: one HEADERS frame
    // of the default maximum frame size (RFC 9113 6.5.2), frame header included.
    k_h2_header_block_max = k_h2_default_max_frame_size + k_h2_frame_header_len,
};

// How many bytes from a HEADERS frame's header on a header event appends after
// its inline capture of inline_len bytes. None when the inline capture holds the
// whole block. Else the frame when it ends the block (END_HEADERS), or up to
// k_h2_header_block_max bytes when CONTINUATION frames carry the rest. Never
// more than the available bytes the read has from the frame on, nor more than
// k_h2_header_block_max.
static __always_inline u32 h2_header_block_append_len(u32 frame_len,
                                                      u8 frame_flags,
                                                      u32 available,
                                                      u32 inline_len) {
    const u32 frame_size = frame_len + k_h2_frame_header_len;
    const u8 block_ends = (frame_flags & k_h2_flag_end_headers) != 0;
    if (block_ends && frame_size <= inline_len) {
        return 0;
    }

    u32 len = block_ends ? frame_size : k_h2_header_block_max;
    if (len > available) {
        len = available;
    }
    if (len > k_h2_header_block_max) {
        len = k_h2_header_block_max;
    }
    return len;
}

// How many bytes from a HEADERS frame's header on a header event holds: the
// appended block when it is longer than the inline capture of inline_len bytes.
static __always_inline u32 h2_header_event_holds(u32 appended_len, u32 inline_len) {
    return appended_len > inline_len ? appended_len : inline_len;
}
