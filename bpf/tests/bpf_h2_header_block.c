// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdio.h>
#include <stdlib.h>

#include <common/h2_header_block.h>

enum {
    k_request_inline = k_kprobes_http2_buf_size,
    k_response_inline = k_kprobes_http2_ret_buf_size,
    k_read = 8192, // a kprobe read copies at most k_iovec_max_len bytes
};

static void assert_u32_eq(u32 expected, u32 actual, const char *message) {
    if (expected != actual) {
        fprintf(stderr, "FAIL: %s\n  expected %u, got %u\n", message, expected, actual);
        exit(1);
    }
}

// a header block that fits the inline capture appends nothing
static void test_inline_block(void) {
    assert_u32_eq(0,
                  h2_header_block_append_len(k_request_inline - k_h2_frame_header_len,
                                             k_h2_flag_end_headers,
                                             k_read,
                                             k_request_inline),
                  "a request frame of the inline size");
    assert_u32_eq(0,
                  h2_header_block_append_len(k_response_inline - k_h2_frame_header_len,
                                             k_h2_flag_end_headers,
                                             k_read,
                                             k_response_inline),
                  "a response frame of the inline size");
    assert_u32_eq(k_request_inline,
                  h2_header_event_holds(0, k_request_inline),
                  "an event without a block holds its inline capture");
}

// a header block past the inline capture is appended whole
static void test_whole_block(void) {
    const u32 frame_len = 600;
    const u32 appended = h2_header_block_append_len(
        frame_len, k_h2_flag_end_headers | k_h2_flag_end_stream, k_read, k_request_inline);
    assert_u32_eq(
        frame_len + k_h2_frame_header_len, appended, "a request frame past the inline size");
    assert_u32_eq(
        appended, h2_header_event_holds(appended, k_request_inline), "the event holds the frame");

    assert_u32_eq(k_response_inline + 1,
                  h2_header_block_append_len(k_response_inline + 1 - k_h2_frame_header_len,
                                             k_h2_flag_end_headers,
                                             k_read,
                                             k_response_inline),
                  "a response frame one past the inline size");
    assert_u32_eq(k_h2_header_block_max,
                  h2_header_block_append_len(k_h2_default_max_frame_size,
                                             k_h2_flag_end_headers,
                                             2 * k_h2_header_block_max,
                                             k_request_inline),
                  "a frame of the default maximum size");
}

// what the read does not have, or what passes the cap, is not appended: the
// event then holds less than the frame, which leaves the table unreliable
static void test_cut_block(void) {
    const u32 frame_len = 600;
    const u32 available = 400;
    const u32 appended =
        h2_header_block_append_len(frame_len, k_h2_flag_end_headers, available, k_request_inline);
    assert_u32_eq(available, appended, "a frame past the end of the read");
    assert_u32_eq(1,
                  h2_header_event_holds(appended, k_request_inline) <
                      frame_len + k_h2_frame_header_len,
                  "the event holds less than the cut frame");

    const u32 too_long = k_h2_default_max_frame_size + 1;
    const u32 capped = h2_header_block_append_len(
        too_long, k_h2_flag_end_headers, 2 * k_h2_header_block_max, k_request_inline);
    assert_u32_eq(k_h2_header_block_max, capped, "a frame past the cap");
    assert_u32_eq(1,
                  h2_header_event_holds(capped, k_request_inline) <
                      too_long + k_h2_frame_header_len,
                  "the event holds less than a frame past the cap");

    assert_u32_eq(0,
                  h2_header_block_append_len(frame_len, k_h2_flag_end_headers, 0, k_request_inline),
                  "a read with nothing left");
}

// without END_HEADERS the CONTINUATION frames after the HEADERS frame come too
static void test_continued_block(void) {
    assert_u32_eq(k_read,
                  h2_header_block_append_len(100, 0, k_read, k_request_inline),
                  "a continued block takes the rest of the read");
    assert_u32_eq(k_h2_header_block_max,
                  h2_header_block_append_len(100, 0, 2 * k_h2_header_block_max, k_request_inline),
                  "a continued block stops at the cap");
}

int main(void) {
    test_inline_block();
    test_whole_block();
    test_cut_block();
    test_continued_block();
    printf("bpf_h2_header_block: all tests passed\n");
    return 0;
}
