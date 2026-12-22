// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// find_parent_goroutine (gotracer/go_common.h) names the goroutine serving the request a goroutine works
// for. inherit_request settles that when a goroutine is created, so it holds at any nesting depth and after
// the goroutines in between have exited and Go has handed their addresses to other requests' goroutines.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_request_owner && bpf/tests/bpf_go_request_owner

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

// Go uprobes read arguments out of pt_regs, and get_offsets_table walks the
// running task to its executable inode. The tests need only enough of each for
// the gotracer headers to compile.
struct pt_regs {
    u64 bx;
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

static long test_read_user(void *dst, u32 size, const void *src) {
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read_user test_read_user

#include <gotracer/go_common.h>

static void expect(bool got, bool want, const char *message) {
    if (got != want) {
        fprintf(stderr, "FAIL: %s (want %d, got %d)\n", message, want, got);
        exit(1);
    }
}

enum { k_goroutines = 64, k_pid = 7 };

static tp_info_t requests[k_goroutines]; // go_trace_map; ts 0: this goroutine serves no request
static goroutine_metadata goroutines[k_goroutines];
static bool known[k_goroutines];
static u64 now;

static void *lookup(void *map, const void *key) {
    const go_addr_key_t *g_key = key;
    if (g_key->pid != k_pid || g_key->addr >= k_goroutines) {
        return NULL;
    }
    if (map == &go_trace_map) {
        return requests[g_key->addr].ts ? &requests[g_key->addr] : NULL;
    }
    if (map == &ongoing_goroutines) {
        return known[g_key->addr] ? &goroutines[g_key->addr] : NULL;
    }
    return NULL;
}

static void reset(void) {
    memset(requests, 0, sizeof(requests));
    memset(goroutines, 0, sizeof(goroutines));
    memset(known, 0, sizeof(known));
    now = 0;
}

static void serve(u64 goroutine) {
    requests[goroutine].ts = ++now;
    requests[goroutine].trace_id[0] = (unsigned char)now;
}

// what the newproc1 return probe does: creator starts goroutine, whose address may have been used before
static void start_as(u64 creator, u64 goroutine, bool one_job) {
    goroutine_metadata metadata = {
        .timestamp = ++now,
        .parent = {.addr = creator, .pid = k_pid},
    };
    inherit_request(&metadata, one_job);
    goroutines[goroutine] = metadata;
    known[goroutine] = true;
    requests[goroutine].ts = 0;
}

static void start(u64 creator, u64 goroutine) {
    start_as(creator, goroutine, true);
}

static u64 owner(u64 goroutine) {
    go_addr_key_t key = {.addr = goroutine, .pid = k_pid};
    return find_parent_goroutine(&key);
}

// the first byte of the trace a call made by goroutine joins, 0: none
static u8 trace_at(u64 goroutine, u64 at) {
    go_addr_key_t key = {.addr = goroutine, .pid = k_pid};
    const tp_info_t *tp = request_trace_of_goroutine(&key, at);
    return tp ? tp->trace_id[0] : 0;
}

static void nested_at_any_depth(void) {
    reset();
    serve(1);
    expect(owner(1) == 1, true, "the goroutine serving a request works for it");
    for (u64 g = 2; g < 40; g++) {
        start(g - 1, g);
    }
    expect(owner(2) == 1, true, "a goroutine started by the request works for it");
    expect(owner(39) == 1, true, "a goroutine 38 levels down still works for the request");
}

static void goroutines_in_between_are_reused(void) {
    reset();
    serve(1);
    start(1, 10);  // a step of request 1
    start(10, 11); // starts the work and exits
    serve(2);
    start(2, 10); // request 2 gets the exited step's address
    expect(owner(11) == 1,
           true,
           "work keeps its request after another request reuses the address between");
    expect(owner(10) == 2, true, "the reused address works for the new request");

    start(11, 10); // and back again: the creator was itself started from this address
    expect(owner(10) == 1,
           true,
           "a goroutine started from a reused address works for its creator's request");
}

static void later_request_on_the_same_goroutine(void) {
    reset();
    serve(1);
    start(1, 10);
    serve(1); // keep-alive: the connection's goroutine serves the next request
    expect(
        owner(10) == 0, true, "work left over from an earlier request does not join the next one");
}

static void no_request(void) {
    reset();
    start(5, 6);
    start(6, 7);
    expect(owner(7) == 0, true, "goroutines started by no request work for none");
    serve(6);
    expect(owner(7) == 0, true, "a worker does not join a request its creator serves later");
    expect(owner(33) == 0, true, "a goroutine never seen starting works for none");
    requests[6].ts = 0;
    expect(owner(7) == 0, true, "nor after that request ends");
}

static void request_has_ended(void) {
    reset();
    serve(1);
    start(1, 10);
    start(10, 11);
    const u64 started = requests[1].ts;
    const u8 trace = requests[1].trace_id[0];
    expect(trace_at(11, now) == trace, true, "work joins its request while it is served");
    requests[1].ts = 0; // answered: the serving goroutine is done
    expect(owner(11) == 0, true, "no goroutine serves the request any more");
    expect(trace_at(10, now) == trace,
           true,
           "work left running still joins the request that started it");
    expect(trace_at(11, now) == trace, true, "and so does the work that work started");
    start(11, 12);
    expect(trace_at(12, now) == trace, true, "also when it is started after the answer");

    serve(1); // the same goroutine serves the connection's next request
    expect(trace_at(10, now) == trace,
           true,
           "work left running keeps its own request, not the next one");
    expect(trace_at(1, now) == requests[1].trace_id[0], true, "the next request has its own trace");

    expect(trace_at(10, started + k_go_work_after_reply_ns) == trace, true, "up to the limit");
    expect(trace_at(10, started + k_go_work_after_reply_ns + 1) == 0, true, "and not past it");
    start(40, 41);
    expect(trace_at(41, now) == 0, true, "work no request started joins none");

    // a pool's worker, started by the request that found no idle one
    serve(2);
    start_as(2, 20, false);
    start(20, 21);
    expect(
        trace_at(20, now) == requests[2].trace_id[0], true, "a worker's first job, while served");
    requests[2].ts = 0;
    start(20, 22);
    expect(trace_at(20, now) == 0, true, "its next jobs may be any request's");
    expect(trace_at(21, now) == 0, true, "and so may what it started for them");
    expect(trace_at(22, now) == 0, true, "then or later");
}

// A thread as the scheduler sees it: m.g0 and g.m point at each other, m.curg is the goroutine it runs.
static void goroutine_of_a_thread(void) {
    enum { k_curg_pos = 0xc0 };
    static u64 g0[8], g[8], other[8], m[32];
    m[0] = (u64)g0;
    m[k_curg_pos / 8] = (u64)g;
    m[k_curg_pos / 8 + 1] = (u64)other;
    g0[k_g_m_off / 8] = g[k_g_m_off / 8] = (u64)m;

    expect(
        goroutine_on_thread((u64)g0, k_curg_pos) == (u64)g, true, "the goroutine the thread runs");
    expect(goroutine_on_thread((u64)g0, 0) == 0, true, "none without the offset of curg");
    expect(
        goroutine_on_thread((u64)g0, k_curg_pos + 8) == 0, true, "none at another field's offset");
    expect(goroutine_on_thread((u64)g, k_curg_pos) == 0, true, "none off the scheduler stack");
    m[k_curg_pos / 8] = 0;
    expect(goroutine_on_thread((u64)g0, k_curg_pos) == 0,
           true,
           "none when the thread runs no goroutine");
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    nested_at_any_depth();
    goroutines_in_between_are_reused();
    later_request_on_the_same_goroutine();
    no_request();
    request_has_ended();
    goroutine_of_a_thread();

    printf("OK: %s\n", __FILE__);
    return 0;
}
