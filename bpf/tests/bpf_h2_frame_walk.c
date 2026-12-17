// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpfcore/bpf_helpers.h>
#undef SEC
#define SEC(name)

// the send being walked: a read outside of it fails
static unsigned char send_mem[1 << 20];
static unsigned long long copied;

static long test_probe_read(void *dst, unsigned int size, const void *src) {
    const unsigned char *p = src;
    if (p < send_mem || p + size > send_mem + sizeof(send_mem)) {
        return -14;
    }
    memcpy(dst, src, size);
    copied += size;
    return 0;
}

static long test_probe_read_kernel(void *dst, unsigned int size, const void *src) {
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read test_probe_read
#define bpf_probe_read_kernel test_probe_read_kernel

enum { k_h2_walk_batch_off_max = 20480 };

#include <common/h2_frame_walk.h>

static h2_walk_t walk;
static unsigned char batch[k_h2_walk_batch_off_max + k_h2_walk_piece_max];

typedef struct seen {
    u8 type;
    u32 len;
    u32 stream;
} seen_t;

static seen_t seen[4096];
static u32 seen_len;
static u32 pause_after; // pauses before the frame of this index, once

static h2_walk_t *h2_walk_state(void) {
    return &walk;
}

static unsigned char *h2_walk_batch(void) {
    return batch;
}

static u8 h2_walk_on_frame(h2_walk_t *w, unsigned char *mem) {
    (void)mem;
    if (pause_after && seen_len == pause_after) {
        pause_after = 0;
        return k_h2_walk_pause;
    }
    seen[seen_len++] = (seen_t){w->frame_type, w->frame_len, w->frame_stream};
    if (w->frame_type != k_h2_frame_headers || !w->frame_len) {
        h2_walk_skip(w, w->frame_len);
        return k_h2_walk_go;
    }
    w->mode = k_h2_walk_mode_block;
    w->want = w->frame_len;
    return k_h2_walk_go;
}

static u8 h2_walk_on_block(h2_walk_t *w, unsigned char *mem) {
    (void)mem;
    h2_walk_next_frame(w);
    return k_h2_walk_go;
}

static void expect(const char *name, const char *what, long want, long got) {
    if (want != got) {
        fprintf(stderr, "FAIL: %s: %s: want %ld, got %ld\n", name, what, want, got);
        exit(1);
    }
}

// Appends a frame whose payload is the low byte of the offset it has in the send.
static u32 put(u32 at, u8 type, u8 flags, u32 stream, u32 len) {
    unsigned char *p = &send_mem[at];
    p[0] = len >> 16;
    p[1] = len >> 8;
    p[2] = len;
    p[3] = type;
    p[4] = flags;
    p[5] = stream >> 24;
    p[6] = stream >> 16;
    p[7] = stream >> 8;
    p[8] = stream;
    at += k_h2_frame_header_len;
    for (u32 i = 0; i < len; i++, at++) {
        send_mem[at] = at;
    }
    return at;
}

static void begin(u32 left) {
    memset(&walk, 0, sizeof(walk));
    memset(batch, 0, sizeof(batch));
    h2_walk_next_frame(&walk);
    walk.left = left;
    seen_len = 0;
    copied = 0;
}

static void run(void) {
    walk.paused = 0;
    for (u32 i = 0; i < k_h2_walk_steps_max; i++) {
        if (h2_frame_walk_step(i, NULL)) {
            break;
        }
    }
}

enum { k_block = 60 };

static void expect_calls(const char *name, u32 calls, u32 body) {
    expect(name, "bad", 0, walk.bad);
    expect(name, "left", 0, walk.left);
    expect(name, "frames", calls * 2, seen_len);
    for (u32 i = 0; i < calls; i++) {
        expect(name, "headers", k_h2_frame_headers, seen[2 * i].type);
        expect(name, "stream", 2 * i + 1, seen[2 * i].stream);
        expect(name, "data", k_h2_frame_data, seen[2 * i + 1].type);
        expect(name, "body", body, seen[2 * i + 1].len);
    }
    expect(name, "block bytes", calls * k_block, walk.used);
}

static u32 put_calls(u32 calls, u32 body) {
    u32 at = 0;
    for (u32 i = 0; i < calls; i++) {
        at = put(at, k_h2_frame_headers, k_h2_flag_end_headers, 2 * i + 1, k_block);
        at = put(at, k_h2_frame_data, k_h2_flag_end_stream, 2 * i + 1, body);
    }
    return at;
}

// Every frame of a send is seen, however many there are, and bodies are not read.
static void test_one_piece(void) {
    const struct {
        const char *name;
        u32 calls;
        u32 body;
    } cases[] = {
        {"one small call", 1, 5},
        {"200 calls", 200, 5},
        {"empty bodies", 50, 0},
        {"bodies far over the 8 KB a send is copied to", 20, 40000},
    };
    for (u32 i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const u32 len = put_calls(cases[i].calls, cases[i].body);
        begin(len);
        walk.seg = (u64)send_mem;
        walk.seg_left = len;
        run();
        expect_calls(cases[i].name, cases[i].calls, cases[i].body);
        expect(cases[i].name,
               "bytes copied",
               cases[i].calls * (2 * k_h2_frame_header_len + k_block),
               copied);
    }
}

// The pieces of a send may end anywhere, frame headers included.
static void test_iovec(void) {
    static struct iovec vec[8192];
    const u32 len = put_calls(12, 700);
    for (u32 size = 2; size < 200; size += size < 12 ? 1 : 37) {
        u32 at = 0;
        u32 n = 0;
        while (at < len) {
            const u32 piece = size * (1 + n % 9);
            const u32 part = len - at < piece ? len - at : piece;
            vec[n++] = (struct iovec){.iov_base = &send_mem[at], .iov_len = part};
            at += part;
            if (n % 5 == 0) { // an empty piece now and then
                vec[n++] = (struct iovec){0};
            }
        }
        begin(len);
        walk.iov = (u64)vec;
        walk.iov_segs = n;
        run();
        expect_calls("iovec", 12, 700);
    }
}

// A send that is written again after a short write starts inside the iovec.
static void test_iovec_drop(void) {
    const u32 len = put_calls(6, 100);
    struct iovec vec[] = {
        {.iov_base = send_mem, .iov_len = 40},
        {.iov_base = &send_mem[40], .iov_len = 300},
        // longer than the send
        {.iov_base = &send_mem[340], .iov_len = sizeof(send_mem) - 340},
    };
    const u32 first = 2 * k_h2_frame_header_len + k_block + 100;
    begin(len - first);
    walk.iov = (u64)vec;
    walk.iov_segs = 3;
    walk.drop = first;
    run();
    expect("drop", "bad", 0, walk.bad);
    expect("drop", "frames", 10, seen_len);
    expect("drop", "first stream", 3, seen[0].stream);

    begin(len + 1);
    walk.iov = (u64)vec;
    walk.iov_segs = 2;
    run();
    expect("iovec shorter than the send", "bad", 1, walk.bad);
}

// The kept start of a frame goes in front of the bytes that finish it.
static void test_joined(void) {
    const u32 len = put_calls(3, 30);
    for (u32 cut = 1; cut < k_h2_frame_header_len + k_block; cut++) {
        unsigned char *kept = &send_mem[sizeof(send_mem) - 256];
        memcpy(kept, send_mem, cut);
        begin(len);
        walk.seg = (u64)kept;
        walk.seg_left = cut;
        walk.next = (u64)&send_mem[cut];
        walk.next_left = len - cut;
        run();
        expect_calls("joined", 3, 30);
        for (u32 i = 0; i < k_block; i++) {
            expect("joined", "block", send_mem[k_h2_frame_header_len + i], batch[i]);
        }
    }
}

// A pause ends the round and loses nothing.
static void test_pause(void) {
    const u32 len = put_calls(10, 30);
    for (u32 at = 1; at < 20; at++) {
        begin(len);
        walk.seg = (u64)send_mem;
        walk.seg_left = len;
        pause_after = at;
        run();
        expect("pause", "paused", 1, walk.paused);
        expect("pause", "frames before it", at, seen_len);
        run();
        expect("pause", "paused again", 0, walk.paused);
        expect_calls("pause", 10, 30);
    }
}

// A send that ends inside a frame leaves what the next one starts with.
static void test_cut(void) {
    const u32 len = put_calls(2, 1000);
    begin(len - 400);
    walk.seg = (u64)send_mem;
    walk.seg_left = len - 400;
    run();
    expect("cut body", "mode", k_h2_walk_mode_skip, walk.mode);
    expect("cut body", "want", 400, walk.want);

    begin(2 * k_h2_frame_header_len + k_block + 1000 + 4);
    walk.seg = (u64)send_mem;
    walk.seg_left = walk.left;
    run();
    expect("cut frame header", "mode", k_h2_walk_mode_header, walk.mode);
    expect("cut frame header", "have", 4, walk.have);
}

// Bytes that are not a frame stop the walk instead of being read as headers.
static void test_not_frames(void) {
    const u32 len = put_calls(2, 1000);
    const u32 inside = 2 * k_h2_frame_header_len + k_block + 10;
    begin(len - inside);
    walk.seg = (u64)&send_mem[inside];
    walk.seg_left = walk.left;
    run();
    expect("inside a body", "bad", 1, walk.bad);

    const struct {
        const char *name;
        u8 type;
        u8 flags;
        u32 stream;
        u32 len;
        bool want;
    } cases[] = {
        {"data", k_h2_frame_data, 0, 1, 10, true},
        {"data of the connection", k_h2_frame_data, 0, 0, 10, false},
        {"data with a flag it has not", k_h2_frame_data, 0x4, 1, 10, false},
        {"headers", k_h2_frame_headers, 0x2d, 1, 10, true},
        {"headers of the connection", k_h2_frame_headers, 0x4, 0, 10, false},
        {"headers with a flag it has not", k_h2_frame_headers, 0x40, 1, 10, false},
        {"priority", k_h2_frame_priority, 0, 1, 5, true},
        {"priority of 6", k_h2_frame_priority, 0, 1, 6, false},
        {"reset", k_h2_frame_rst_stream, 0, 1, 4, true},
        {"settings", k_h2_frame_settings, 0, 0, 12, true},
        {"settings of 13", k_h2_frame_settings, 0, 0, 13, false},
        {"ping", k_h2_frame_ping, 0, 0, 8, true},
        {"ping of a stream", k_h2_frame_ping, 0, 1, 8, false},
        {"window update", k_h2_frame_window_update, 0, 0, 4, true},
        {"window update of 5", k_h2_frame_window_update, 0, 0, 5, false},
        {"continuation", k_h2_frame_continuation, 0x4, 1, 10, true},
        {"continuation that ends a stream", k_h2_frame_continuation, 0x1, 1, 10, false},
        {"unknown", 0x77, 0, 1, 10, false},
    };
    for (u32 i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        expect(
            cases[i].name,
            "valid",
            cases[i].want,
            h2_walk_frame_valid(cases[i].len, cases[i].type, cases[i].flags, 0, cases[i].stream));
    }
    expect("reserved bit", "valid", 0, h2_walk_frame_valid(10, k_h2_frame_data, 0, 0x80, 1));
}

// Bytes that cannot be read end the walk.
static void test_unreadable(void) {
    begin(100);
    walk.seg = (u64)&send_mem[sizeof(send_mem) - 4];
    walk.seg_left = walk.left;
    run();
    expect("unreadable", "bad", 1, walk.bad);
    expect("unreadable", "frames", 0, seen_len);
}

// The first field of a block tells a response from a request.
static void test_opens_response(void) {
    const struct {
        const char *name;
        u8 first;
        bool want;
    } cases[] = {
        {":authority", 0x81, false},
        {":method GET", 0x82, false},
        {":scheme https", 0x87, false},
        {":status 200", 0x88, true},
        {":status 500", 0x8e, true},
        {"accept-charset", 0x8f, false},
        {"a dynamic entry", 0xbe, false},
        {"a new :path", 0x44, false},
        {"a new :status", 0x48, true},
        {"a new name", 0x40, false},
        {"a :status that is not kept", 0x08, true},
        {"a :status that is never kept", 0x18, true},
        {"a :path that is not kept", 0x04, false},
        {"a table size of 8", 0x28, false},
    };
    for (u32 i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        expect(cases[i].name, "response", cases[i].want, h2_block_opens_response(cases[i].first));
    }
}

int main(void) {
    test_opens_response();
    test_one_piece();
    test_iovec();
    test_iovec_drop();
    test_joined();
    test_pause();
    test_cut();
    test_not_frames();
    test_unreadable();
    printf("bpf_h2_frame_walk: all tests passed\n");
    return 0;
}
