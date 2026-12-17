// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/algorithm.h>
#include <common/backup_buffer.h>
#include <common/connection_info.h>
#include <common/http_info.h>
#include <common/http_types.h>
#include <common/lw_thread.h>
#include <common/preempt_guard.h>
#include <common/protocol_http_helpers.h>
#include <common/usdt.h>

#include <generictracer/h2_flow.h>
#include <generictracer/k_tracer_tailcall.h>
#include <generictracer/protocol_common.h>

#include <generictracer/maps/protocol_cache.h>

// Temporary tracking of tcp_recvmsg arguments
typedef struct recv_args {
    u64 sock_ptr; // linux sock or socket address
    // stashed at recv entry so the kretprobe can read msg_name, which the kernel
    // fills with the source address on return, to classify unconnected UDP DNS
    u64 msg_ptr;
    // this is done because bpf2go cannot generate the go bindings of this
    // struct containing a 'iovec_iter_ctx iovec_ctx' member
    unsigned char iovec_ctx[sizeof(iovec_iter_ctx)];
} recv_args_t;

static __always_inline enum protocol_type
protocol_type_for_conn_info(const pid_connection_info_t *info) {
    const enum protocol_type *cached_protocol_type =
        bpf_map_lookup_elem(&protocol_cache, &info->conn);
    if (!cached_protocol_type) {
        if (already_tracked_http(info)) {
            return k_protocol_type_http;
        }
    }
    return cached_protocol_type ? *cached_protocol_type : k_protocol_type_unknown;
}

static __always_inline call_protocol_args_t *make_protocol_args(const pid_connection_info_t *info,
                                                                const lw_thread_t lw_thread,
                                                                const protocol_selector_t protocols,
                                                                void *u_buf,
                                                                int bytes_len,
                                                                u8 ssl,
                                                                u8 direction,
                                                                u16 orig_dport,
                                                                struct sock *sk) {
    if (bytes_len <= 0) {
        return 0;
    }

    call_protocol_args_t *args = protocol_args();
    if (!args) {
        return 0;
    }

    args->ssl = ssl;
    args->bytes_len = bytes_len;
    args->direction = direction;
    args->orig_dport = orig_dport;
    args->sock_ptr = (u64)sk;
    args->u_buf = (u64)u_buf;
    args->user_buf = 0;
    args->user_len = 0;
    args->iov = 0;
    args->iov_segs = 0;
    args->total_len = (u32)bytes_len;
    args->readable_len = (u32)bytes_len;
    args->seq = 0;
    args->seq_valid = 0;
    args->lw_thread = lw_thread;
    args->protocols = protocols;
    args->protocol_type = protocol_type_for_conn_info(info);

    args->pid_conn = *info;
    __builtin_memset(args->small_buf, 0, sizeof(args->small_buf));
    u32 small_buf_len = (u32)bytes_len;
    bpf_clamp_umax(small_buf_len, sizeof(args->small_buf));
    bpf_probe_read(args->small_buf, small_buf_len, (void *)args->u_buf);

    return args;
}

// Hands a buffer to the protocol parsers together with where it sits in its
// connection's byte stream:
//   - rest: what u_buf holds a truncated copy of, or NULL: the user buffer, or
//     with rest_segs the iovec array of that many segments;
//   - total_len: the bytes the syscall carried;
//   - readable_len: the bytes readable at u_buf;
//   - seq: the TCP sequence of the first byte, when seq_valid.
// Scalars and not a struct: the tcp_sendmsg probe has no stack left for one.
static __always_inline void handle_stream_buf_with_connection(void *ctx,
                                                              pid_connection_info_t *pid_conn,
                                                              void *u_buf,
                                                              int bytes_len,
                                                              const void *rest,
                                                              u32 rest_segs,
                                                              u32 total_len,
                                                              u32 readable_len,
                                                              u32 seq,
                                                              u8 seq_valid,
                                                              u8 ssl,
                                                              u8 direction,
                                                              u16 orig_dport,
                                                              struct sock *sk) {
    call_protocol_args_t *args = make_protocol_args(pid_conn,
                                                    k_lw_thread_none,
                                                    k_protocol_selector_all,
                                                    u_buf,
                                                    bytes_len,
                                                    ssl,
                                                    direction,
                                                    orig_dport,
                                                    sk);
    if (!args) {
        return;
    }

    if (rest && total_len > (u32)bytes_len) {
        if (rest_segs) {
            args->iov = (u64)rest;
            args->iov_segs = rest_segs;
        } else {
            args->user_buf = (u64)rest;
            args->user_len = total_len;
        }
    }
    args->total_len = total_len;
    args->readable_len = readable_len;
    args->seq = seq;
    args->seq_valid = seq_valid;

    preempt_guarded_tail_call(ctx, &jump_table, k_tail_handle_buf_with_args);
}

// Walks the frames of a send or read that h2_flow_enter placed, where the bytes
// are: src is the user buffer, or the iovec array of segs segments. They need no
// copy and no parser to recognize them. Returns only when it could not.
static __always_inline void handle_h2_frames(void *ctx,
                                             const pid_connection_info_t *pid_conn,
                                             const void *src,
                                             u32 segs,
                                             u32 len,
                                             u32 seq,
                                             u8 direction,
                                             u16 orig_dport,
                                             struct sock *sk) {
    call_protocol_args_t *args = protocol_args();
    if (!args || !src) {
        return;
    }
    args->pid_conn = *pid_conn;
    args->ssl = NO_SSL;
    args->direction = direction;
    args->orig_dport = orig_dport;
    args->sock_ptr = (u64)sk;
    args->u_buf = 0;
    args->bytes_len = (int)len;
    args->user_buf = segs ? 0 : (u64)src;
    args->user_len = len;
    args->iov = segs ? (u64)src : 0;
    args->iov_segs = segs;
    args->total_len = len;
    args->readable_len = len;
    args->seq = seq;
    args->seq_valid = k_seq_exact;
    args->lw_thread = k_lw_thread_none;
    args->protocols = k_protocol_selector_all;
    args->protocol_type = k_protocol_type_unknown;

    preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_http2);
}

static __always_inline void handle_buf_with_connection(void *ctx,
                                                       pid_connection_info_t *pid_conn,
                                                       void *u_buf,
                                                       int bytes_len,
                                                       u8 ssl,
                                                       u8 direction,
                                                       u16 orig_dport,
                                                       struct sock *sk) {
    handle_stream_buf_with_connection(ctx,
                                      pid_conn,
                                      u_buf,
                                      bytes_len,
                                      NULL,
                                      0,
                                      (u32)bytes_len,
                                      (u32)bytes_len,
                                      0,
                                      0,
                                      ssl,
                                      direction,
                                      orig_dport,
                                      sk);
}

// For the socket filter's capture, which holds only the first
// k_backup_buffer_len bytes of what the syscall carried.
static __always_inline void handle_backup_buf_with_connection(void *ctx,
                                                              pid_connection_info_t *pid_conn,
                                                              backup_buffer_t *backup,
                                                              int bytes_len,
                                                              u8 direction,
                                                              u16 orig_dport,
                                                              struct sock *sk) {
    handle_stream_buf_with_connection(ctx,
                                      pid_conn,
                                      backup->buf,
                                      bytes_len,
                                      NULL,
                                      0,
                                      (u32)bytes_len,
                                      min((u32)bytes_len, (u32)k_backup_buffer_len),
                                      0,
                                      0,
                                      NO_SSL,
                                      direction,
                                      orig_dport,
                                      sk);
}

static __always_inline void handle_light_weight_thread_buf(void *ctx,
                                                           const lw_thread_t lw_thread,
                                                           protocol_selector_t protocols,
                                                           pid_connection_info_t *pid_conn,
                                                           void *u_buf,
                                                           int bytes_len,
                                                           u8 ssl,
                                                           u8 direction,
                                                           u16 orig_dport) {
    call_protocol_args_t *args = make_protocol_args(
        pid_conn, lw_thread, protocols, u_buf, bytes_len, ssl, direction, orig_dport, 0);
    if (!args) {
        return;
    }

    preempt_guarded_tail_call(ctx, &jump_table, k_tail_handle_buf_with_args);
}

static __always_inline void
read_skb_bytes(const void *skb, u32 offset, unsigned char *buf, const u32 len, const u32 max_len) {
    enum : u32 { k_block_size = 16 };
    const u32 niter = max_len / k_block_size;

    // prevent register narrowing and the verifier from losing track of things
    u64 remaining = len;
    barrier_var(remaining);

    if (remaining > max_len) {
        remaining = max_len;
    }

    for (u32 i = 0; i < niter; ++i) {
        if (remaining <= k_block_size) {
            break;
        }

        bpf_skb_load_bytes(skb, offset, buf, k_block_size);

        buf += k_block_size;
        offset += k_block_size;
        remaining -= k_block_size;
    }

    // makes 5.15 happy
    u64 last = remaining - 1;
    barrier_var(last);

    if (last >= k_block_size) {
        return;
    }

    bpf_skb_load_bytes(skb, offset, buf, last + 1);
}
