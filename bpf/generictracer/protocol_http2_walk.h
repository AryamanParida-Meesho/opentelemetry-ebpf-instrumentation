// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Included by protocol_http2.h. Where bpf_loop is available, this reads a send
// or read whole: every frame header, every header block, in as few events as
// the batch buffer allows, usually one. The state of each direction of a
// connection is kept between calls, so a frame may be cut anywhere, and bytes
// written again after a short write are read once.
//
// obi_protocol_http2 finds the bytes -> _walk fills a batch and sends it
// [-> _walk_dropped when the ring buffer had no room] -> the requests that
// begin in it -> _walk again when there is more.

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/http2_batch.h>

enum {
    // The batch is built in the large buffer scratch. An item is begun only
    // when it fits below this whole, and copied in pieces that end below
    // k_h2_block_walk_off, where a dropped block is walked.
    k_h2_walk_batch_off_max = 20480,
    k_h2_batch_align_mask = k_http2_batch_align - 1,
    k_h2_batch_end_max =
        sizeof(http2_batch_item_t) + sizeof(http2_batch_end_t) + k_kprobes_http2_buf_size,
    // a finished request may follow the last block, and another at the end
    k_h2_batch_soft_max = k_h2_walk_batch_off_max - 3 * k_h2_batch_end_max,
    // requests of one round that get the whole server start, a program or more
    // each; the rest get one without a look for the caller's trace on the wire
    k_h2_walk_full_server_starts = 4,
};

#include <common/h2_frame_walk.h>
#include <common/ssl_connection.h>

#include <generictracer/h2_flow.h>

_Static_assert(sizeof(http2_batch_t) + sizeof(http2_batch_item_t) + k_h2_header_block_max <=
                   k_h2_batch_soft_max,
               "a block of the default maximum frame size must fit an empty batch");
_Static_assert(k_h2_walk_batch_off_max + k_h2_walk_piece_max <= k_h2_block_walk_off,
               "a piece of a block must end before the state of the dropped block walk");
_Static_assert((sizeof(http2_batch_t) & k_h2_batch_align_mask) == 0, "items are aligned");

SCRATCH_MEM_TYPED(h2_walk, h2_walk_t)

static __always_inline h2_walk_t *h2_walk_state(void) {
    return h2_walk_mem();
}

static __always_inline unsigned char *h2_walk_batch(void) {
    return tcp_large_buffers_mem();
}

// The direction's entry in h2_cut_frames. The scan without bpf_loop keeps its
// own under the plain connection; a pid leaves the two top bits free.
static __always_inline void h2_walk_cut_key(pid_connection_info_t *key, u8 flow) {
    key->pid |= (u32)flow << 30;
}

// The tables whose blocks travel in this flow. Both while it is not known which
// end sends the requests.
static __always_inline u8 h2_flow_tables(const http2_conn_info_data_t *conn, u8 flow) {
    const u8 begins = (conn->req_flows >> (flow & k_h2_flows_mask)) & 1;
    const u8 other_begins = (conn->req_flows >> ((flow ^ 1) & k_h2_flows_mask)) & 1;
    if (begins == other_begins) {
        return h2_hpack_req_unreliable | h2_hpack_resp_unreliable;
    }
    return begins ? h2_hpack_req_unreliable : h2_hpack_resp_unreliable;
}

static __always_inline u8 h2_flow_role(const http2_conn_info_data_t *conn, u8 flow) {
    switch (h2_flow_tables(conn, flow)) {
    case h2_hpack_req_unreliable:
        return k_h2_walk_role_requests;
    case h2_hpack_resp_unreliable:
        return k_h2_walk_role_responses;
    default:
        return k_h2_walk_role_unknown;
    }
}

// The bit of http2_conn_info_data_t.req_flows a flow's role sets.
static __always_inline u8 h2_role_flow(u8 role, u8 flow) {
    if (role == k_h2_walk_role_unknown) {
        return 0;
    }
    const u8 requests = role == k_h2_walk_role_requests ? flow : flow ^ 1;
    return 1 << (requests & k_h2_flows_mask);
}

static __always_inline void h2_conn_poison(http2_conn_info_data_t *conn, u8 tables) {
    if (tables & h2_hpack_req_unreliable) {
        conn->req_hpack_poisoned = h2_next_hpack_gen(conn->req_hpack_poisoned);
    }
    if (tables & h2_hpack_resp_unreliable) {
        conn->resp_hpack_poisoned = h2_next_hpack_gen(conn->resp_hpack_poisoned);
    }
}

// The walk cannot go on: the blocks left are not read, and the next send does
// not start where this one is known to end.
static __always_inline void h2_walk_abandon(grpc_frames_ctx_t *g_ctx) {
    h2_walk_t *w = h2_walk_state();
    http2_conn_info_data_t *conn =
        bpf_map_lookup_elem(&ongoing_http2_connections, &g_ctx->args.pid_conn);
    if (!w || !conn || (!w->left && w->mode != k_h2_walk_mode_frame)) {
        return; // every block was read, so only requests are lost
    }
    h2_conn_poison(conn, h2_flow_tables(conn, w->flow));
    conn->flow[w->flow & k_h2_flows_mask].synced = 0;
}

static __always_inline http2_batch_item_t *h2_batch_item_at(unsigned char *mem, u32 at) {
    bpf_clamp_umax(at, k_h2_walk_batch_off_max);
    return (http2_batch_item_t *)&mem[at];
}

// Adds a finished request to the batch, when the stream's response travels in
// this direction. The caller has made room for it.
static __always_inline void
h2_walk_end_stream(grpc_frames_ctx_t *g_ctx, h2_walk_t *w, unsigned char *mem, u32 stream_id) {
    http2_conn_stream_t *key = &g_ctx->stream;
    key->stream_id = stream_id;
    const http2_grpc_request_t *info = bpf_map_lookup_elem(&ongoing_http2_grpc, key);
    if (!info || !h2_response_direction(info->type, w->direction)) {
        return;
    }
    w->open_stream = 0;

    http2_batch_item_t *item = h2_batch_item_at(mem, w->used);
    http2_batch_end_t *end = (http2_batch_end_t *)(item + 1);
    end->conn_info = info->conn_info;
    end->len = (u32)info->len;
    end->start_monotime_ns = info->start_monotime_ns;
    end->end_monotime_ns = bpf_ktime_get_ns();
    end->tp = info->tp;
    end->parent_status = info->parent_status;
    bpf_memset(end->_pad, 0, sizeof(end->_pad));

    u32 held = h2_frame_payload_len(info->data) + k_h2_frame_header_len;
    bpf_clamp_umax(held, k_kprobes_http2_buf_size);
    if (bpf_probe_read_kernel((unsigned char *)(end + 1), held, info->data) != 0) {
        held = 0;
    }
    item->kind = k_event_type_k_http2_request;
    item->type = info->type;
    item->len = sizeof(*end) + held;
    item->stream_id = stream_id;
    w->used +=
        (sizeof(*item) + sizeof(*end) + held + k_h2_batch_align_mask) & ~(u32)k_h2_batch_align_mask;

    if (info->type == k_event_type_http_client) {
        obi_ctx__restore_server(&info->tp);
    } else if (http_server_index_enabled()) {
        unindex_http_server_trace(key->pid_conn.pid, &info->tp);
    }
    bpf_map_delete_elem(&ongoing_http2_grpc, key);
    ssl_request_done(&g_ctx->args.pid_conn);

    // without this the per-stream entries would leak until the LRU evicts them
    egress_key_t e_key = {
        .d_port = key->pid_conn.conn.d_port,
        .s_port = key->pid_conn.conn.s_port,
        .stream_id = stream_id,
    };
    sort_egress_key(&e_key);
    bpf_map_delete_elem(&outgoing_trace_map, &e_key);
}

static __always_inline bool
h2_walk_item_opens_response(const unsigned char *mem, u32 frame, u32 held) {
    bpf_clamp_umax(frame, k_h2_walk_batch_off_max);
    const u8 flags = mem[frame + 4];
    const u32 block = k_h2_frame_header_len + ((flags & k_h2_flag_padded) ? 1 : 0) +
                      ((flags & k_h2_flag_priority) ? k_h2_priority_payload_len : 0);
    return held > block && h2_block_opens_response(mem[frame + block]);
}

// Closes the open item: its block is complete, or cut for good.
static __always_inline u8 h2_walk_close_item(grpc_frames_ctx_t *g_ctx,
                                             h2_walk_t *w,
                                             unsigned char *mem,
                                             u8 cut) {
    const u32 at = w->item;
    http2_batch_item_t *item = h2_batch_item_at(mem, at);
    const u32 stream_id = item->stream_id;
    const u32 len = w->used - at - sizeof(*item);
    item->len = len;
    w->used = (w->used + k_h2_batch_align_mask) & ~(u32)k_h2_batch_align_mask;
    w->item = 0;

    if (w->item_start && w->role == k_h2_walk_role_unknown) {
        w->role = k_h2_walk_role_requests;
        if (h2_walk_item_opens_response(mem, at + sizeof(*item), len)) {
            // the stream is from before this connection was watched
            w->role = k_h2_walk_role_responses;
            w->item_start = 0;
            item->kind = k_event_type_k_http2_response_headers;
            item->type = request_type_by_direction(w->direction, PACKET_TYPE_RESPONSE);
        }
    }
    if (w->item_start) {
        const u32 n = w->starts;
        h2_walk_start_t *start = &w->start[n & k_h2_walk_starts_mask];
        start->stream_id = stream_id;
        start->len = w->left + len;
        start->off = at + sizeof(*item);
        start->held = len;
        w->starts = n + 1;
    }
    const u8 request = item->kind == k_event_type_k_http2_request_headers;
    if (w->item_ends) {
        h2_walk_end_stream(g_ctx, w, mem, stream_id);
    }
    if (cut) {
        w->poison |= request ? h2_hpack_req_unreliable : h2_hpack_resp_unreliable;
        return k_h2_walk_pause;
    }
    return k_h2_walk_go;
}

// Copies the frame whose header was just read into the open item.
static __always_inline void h2_walk_copy_frame(h2_walk_t *w, unsigned char *mem) {
    u32 at = w->used;
    bpf_clamp_umax(at, k_h2_walk_batch_off_max);
    bpf_memcpy(&mem[at], w->hdr, k_h2_frame_header_len);
    w->used = at + k_h2_frame_header_len;
    w->mode = k_h2_walk_mode_block;

    const u32 room = k_h2_batch_soft_max > w->used ? k_h2_batch_soft_max - w->used : 0;
    w->want = w->frame_len < room ? w->frame_len : room;
    w->rest = w->frame_len - w->want;
}

static __always_inline u8 h2_walk_on_block(h2_walk_t *w, unsigned char *mem) {
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    if (!g_ctx) {
        return k_h2_walk_pause;
    }
    const u32 rest = w->rest;
    const u8 cut = rest != 0;
    if (!cut && !(w->frame_flags & k_h2_flag_end_headers)) {
        h2_walk_next_frame(w); // CONTINUATION frames carry the rest
        return k_h2_walk_go;
    }
    h2_walk_skip(w, rest);
    return h2_walk_close_item(g_ctx, w, mem, cut);
}

static __always_inline u8 h2_walk_on_headers(grpc_frames_ctx_t *g_ctx,
                                             h2_walk_t *w,
                                             unsigned char *mem) {
    const u32 block = w->frame_len < k_h2_header_block_max ? w->frame_len : k_h2_header_block_max;
    const u32 used = w->used;
    if (w->starts >= k_h2_walk_starts_max ||
        (used > sizeof(http2_batch_t) &&
         used + sizeof(http2_batch_item_t) + k_h2_frame_header_len + block > k_h2_batch_soft_max)) {
        return k_h2_walk_pause;
    }

    const u32 stream_id = w->frame_stream;
    const u8 ends = w->frame_flags & k_h2_flag_end_stream;
    g_ctx->stream.stream_id = stream_id;
    const http2_grpc_request_t *info = bpf_map_lookup_elem(&ongoing_http2_grpc, &g_ctx->stream);
    // trailers may follow once a response is done here, and begin nothing
    const u8 begins = !info && w->role != k_h2_walk_role_responses;
    if (begins && ends && w->frame_len <= 2) {
        // an end in a start, likely of a request from before this connection was watched
        h2_walk_skip(w, w->frame_len);
        return k_h2_walk_go;
    }
    const u8 response = info ? h2_response_direction(info->type, w->direction)
                             : w->role == k_h2_walk_role_responses;

    http2_batch_item_t *item = h2_batch_item_at(mem, used);
    item->kind =
        response ? k_event_type_k_http2_response_headers : k_event_type_k_http2_request_headers;
    item->type = request_type_by_direction(w->direction,
                                           response ? PACKET_TYPE_RESPONSE : PACKET_TYPE_REQUEST);
    item->len = 0;
    item->stream_id = stream_id;
    w->item = used;
    w->item_start = begins;
    w->item_ends = info && response && ends;
    w->open_stream = info && response && !ends ? stream_id : 0;
    w->used = used + sizeof(*item);

    h2_walk_copy_frame(w, mem);
    return w->want ? k_h2_walk_go : h2_walk_on_block(w, mem);
}

static __always_inline u8 h2_walk_on_frame(h2_walk_t *w, unsigned char *mem) {
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    if (!g_ctx) {
        return k_h2_walk_pause;
    }
    const u8 type = w->frame_type;

    if (w->item) {
        if (type != k_h2_frame_continuation) {
            // a block another frame interrupts never ends; the frame is next
            return h2_walk_close_item(g_ctx, w, mem, 1);
        }
        h2_walk_copy_frame(w, mem);
        return w->want ? k_h2_walk_go : h2_walk_on_block(w, mem);
    }

    if (type == k_h2_frame_headers) {
        return h2_walk_on_headers(g_ctx, w, mem);
    }
    if (type == k_h2_frame_data && (w->frame_flags & k_h2_flag_end_stream)) {
        if (w->used > k_h2_batch_soft_max) {
            return k_h2_walk_pause;
        }
        h2_walk_end_stream(g_ctx, w, mem, w->frame_stream);
    }
    h2_walk_skip(w, w->frame_len);
    if (type == k_h2_frame_push_promise) {
        // its block goes into the response table unseen
        w->poison |= h2_hpack_resp_unreliable;
        return k_h2_walk_pause;
    }
    return k_h2_walk_go;
}

// Where the connection stands in this direction, against where these bytes
// start. Sets how many of them were walked before. Returns false when bytes in
// between were missed.
static __always_inline bool
h2_flow_continues(const h2_flow_t *flow, const call_protocol_args_t *args, u32 seq, u32 *walked) {
    *walked = 0;
    if (args->seq_valid != k_seq_exact) {
        // a read follows the one before; a write is taken to start a frame
        return args->direction == TCP_RECV;
    }
    const s32 ahead = (s32)(flow->next_seq - seq);
    if (ahead < 0) {
        return false;
    }
    // a write that was cut short is written again from where it stopped, and
    // a peek is read again
    *walked = (u32)ahead;
    return true;
}

// Puts the start of a frame kept from the last call in front of these bytes.
static __always_inline u32 h2_walk_take_cut(const grpc_frames_ctx_t *g_ctx, h2_walk_t *w) {
    pid_connection_info_t key = g_ctx->args.pid_conn;
    h2_walk_cut_key(&key, w->flow);
    const h2_cut_frame_t *cut = bpf_map_lookup_elem(&h2_cut_frames, &key);
    unsigned char *joined = h2_joined_mem();
    if (!cut || !joined) {
        return 0;
    }
    u32 kept = cut->len;
    bpf_clamp_umax(kept, k_h2_cut_keep_len);
    if (bpf_probe_read_kernel(joined, kept, cut->data) != 0) {
        kept = 0;
    }
    bpf_map_delete_elem(&h2_cut_frames, &key);
    if (kept) {
        w->next = w->seg;
        w->next_left = w->seg_left;
        w->seg = (u64)joined;
        w->seg_left = kept;
        w->left += kept;
    }
    return kept;
}

// Finds the bytes of this send or read and the state they continue from.
// Returns false when there is nothing to walk.
static __always_inline bool h2_walk_begin(grpc_frames_ctx_t *g_ctx, http2_conn_info_data_t *conn) {
    const call_protocol_args_t *args = &g_ctx->args;
    h2_walk_t *w = h2_walk_state();
    if (!w || !conn) {
        return false;
    }
    g_ctx->walking = 1;
    bpf_memset(w, 0, __builtin_offsetof(h2_walk_t, hdr));
    h2_walk_next_frame(w);

    w->direction = args->direction;
    w->flow = h2_flow_index(&args->pid_conn, args->direction, args->orig_dport);
    w->tracked = args->seq_valid == k_seq_exact || args->direction == TCP_RECV;
    w->role = h2_flow_role(conn, w->flow);

    // the preface, when there was one, is behind us
    const u32 held = (u32)args->bytes_len;
    const u32 behind = args->readable_len > held ? args->readable_len - held : 0;
    const u32 total = args->total_len > behind ? args->total_len - behind : held;
    const u32 seq = args->seq + behind;
    w->end_seq = seq + total;

    h2_flow_t *flow = &conn->flow[w->flow & k_h2_flows_mask];
    const bool synced = w->tracked && flow->synced;
    u32 walked = 0;
    const bool continues = synced && h2_flow_continues(flow, args, seq, &walked);
    if (synced && !continues) {
        h2_conn_poison(conn, h2_flow_tables(conn, w->flow));
    }
    if (walked >= total) {
        return false;
    }

    u32 len = total;
    if (args->user_buf) {
        w->seg = args->user_buf + behind + walked;
        w->seg_left = len - walked;
    } else if (args->iov_segs) {
        w->iov = args->iov;
        w->iov_segs = args->iov_segs;
        w->drop = behind + walked;
    } else {
        len = held;
        if (walked > len) {
            walked = len;
        }
        w->seg = args->u_buf + walked;
        w->seg_left = len - walked;
        w->unread = total - len;
    }
    w->left = len - walked;

    const u32 skip = flow->skip;
    const u8 cut = flow->cut;
    flow->synced = 0;
    flow->skip = 0;
    flow->cut = 0;
    if (!continues) {
        return true;
    }
    if (cut) {
        if (!h2_walk_take_cut(g_ctx, w)) {
            h2_conn_poison(conn, h2_flow_tables(conn, w->flow));
        }
    } else if (skip) {
        h2_walk_skip(w, skip);
    }
    return true;
}

// Keeps the frame the bytes ended inside of for the next call. Returns false
// when it is too long to keep.
static __always_inline bool
h2_walk_keep_cut(const grpc_frames_ctx_t *g_ctx, h2_walk_t *w, unsigned char *mem) {
    h2_cut_frame_t *cut = h2_cut_frame_mem();
    if (!cut) {
        return false;
    }
    u32 len = 0;
    if (w->item) {
        u32 at = w->item + sizeof(http2_batch_item_t);
        bpf_clamp_umax(at, k_h2_walk_batch_off_max);
        len = w->used - at;
        if (len > k_h2_cut_keep_len - k_h2_frame_header_len) {
            return false;
        }
        bpf_clamp_umax(len, k_h2_cut_keep_len - k_h2_frame_header_len);
        bpf_probe_read_kernel(cut->data, len, &mem[at]);
    }
    if (w->mode == k_h2_walk_mode_header) {
        u32 have = w->have;
        bpf_clamp_umax(have, k_h2_frame_header_len);
        bpf_probe_read_kernel(&cut->data[len], have, w->hdr);
        len += have;
    }
    cut->skip = 0;
    cut->len = len;

    pid_connection_info_t key = g_ctx->args.pid_conn;
    h2_walk_cut_key(&key, w->flow);
    if (bpf_map_update_elem(&h2_cut_frames, &key, cut, BPF_ANY) != 0) {
        return false;
    }
    if (w->item) {
        w->used = w->item;
        w->item = 0;
    }
    return true;
}

// The bytes end here: settles what they leave open, for the next call.
static __always_inline void h2_walk_finish(grpc_frames_ctx_t *g_ctx,
                                           h2_walk_t *w,
                                           unsigned char *mem,
                                           http2_conn_info_data_t *conn) {
    if (!conn) {
        w->left = 0;
        return;
    }
    h2_flow_t *flow = &conn->flow[w->flow & k_h2_flows_mask];

    bool known = !w->bad;
    if (known && w->unread) {
        // past the bytes that could be read; only a body may be there
        known = w->mode == k_h2_walk_mode_skip && w->want >= w->unread;
        if (known) {
            h2_walk_skip(w, w->want - w->unread);
        }
    }
    if (known && w->mode != k_h2_walk_mode_skip && (w->item || w->have)) {
        if (w->tracked && h2_walk_keep_cut(g_ctx, w, mem)) {
            flow->cut = 1;
        } else if (w->item && w->mode == k_h2_walk_mode_block) {
            // too long to keep: the block goes as far as it was read
            const u32 rest = w->want + w->rest;
            h2_walk_close_item(g_ctx, w, mem, 1);
            h2_walk_skip(w, rest);
        } else {
            known = false;
        }
    }
    if (known) {
        flow->next_seq = w->end_seq;
        flow->skip = w->mode == k_h2_walk_mode_skip ? w->want : 0;
        flow->synced = w->tracked;
    } else {
        if (w->item) {
            w->used = w->item;
            w->item = 0;
        }
        w->poison |= h2_flow_tables(conn, w->flow);
    }

    // a response whose end is not here ends with its headers, as without the walk
    if (w->open_stream) {
        h2_walk_end_stream(g_ctx, w, mem, w->open_stream);
    }
    w->left = 0;
    h2_walk_next_frame(w);
}

// Sends the batch. Returns whether the ring buffer took it.
static __always_inline bool h2_walk_send_batch(const grpc_frames_ctx_t *g_ctx,
                                               const h2_walk_t *w,
                                               unsigned char *mem,
                                               http2_conn_info_data_t *conn) {
    http2_batch_t *batch = (http2_batch_t *)mem;
    bpf_memset(batch, 0, sizeof(*batch));
    batch->flags = k_event_type_k_http2_batch;
    batch->ssl = g_ctx->args.ssl;
    task_pid(&batch->pid);
    batch->len = w->used - sizeof(*batch);

    if (conn) {
        batch->new_conn_id = conn->id;
        batch->hpack_flags = ((conn->req_hpack_poisoned != 0) * h2_hpack_req_unreliable) |
                             ((conn->resp_hpack_poisoned != 0) * h2_hpack_resp_unreliable);
        batch->req_hpack_gen = conn->req_hpack_poisoned;
        batch->resp_hpack_gen = conn->resp_hpack_poisoned;
        batch->req_hpack_lost = conn->req_hpack_lost;
        batch->resp_hpack_lost = conn->resp_hpack_lost;
        if (http2_flag_new(conn->flags)) {
            batch->hpack_flags |= h2_hpack_new_connection;
            conn->flags &= ~http2_conn_flag_new;
        }
        conn->req_flows |= h2_role_flow(w->role, w->flow);
    } else {
        batch->hpack_flags = h2_hpack_req_unreliable | h2_hpack_resp_unreliable;
    }

    u32 size = w->used;
    bpf_clamp_umax(size, k_h2_walk_batch_off_max + k_h2_batch_end_max);
    return events_ringbuf_output(batch, size) == 0;
}

// After a batch: what it could not hold is a gap, then the requests that began
// in it, then the rest of the bytes.
static __always_inline void h2_walk_batch_done(void *ctx, grpc_frames_ctx_t *g_ctx, h2_walk_t *w) {
    if (w->poison) {
        http2_conn_info_data_t *conn =
            bpf_map_lookup_elem(&ongoing_http2_connections, &g_ctx->args.pid_conn);
        if (conn) {
            h2_conn_poison(conn, w->poison);
        }
        w->poison = 0;
    }
    h2_walk_resume(ctx, g_ctx);
}

static __always_inline void h2_walk_resume(void *ctx, grpc_frames_ctx_t *g_ctx) {
    h2_walk_t *w = h2_walk_state();
    unsigned char *mem = h2_walk_batch();
    if (!w || !mem) {
        return;
    }

    const u32 next = w->next_start;
    if (next < w->starts) {
        if (w->direction == TCP_RECV && next < k_h2_walk_full_server_starts) {
            const h2_walk_start_t *start = &w->start[next & k_h2_walk_starts_mask];
            w->next_start = next + 1;
            g_ctx->stream.stream_id = start->stream_id;
            g_ctx->args.u_buf = (u64)mem + start->off;
            g_ctx->args.bytes_len = (int)start->len;
            g_ctx->pos = 0;
            h2_tail_call(ctx, g_ctx, k_tail_protocol_http2_grpc_handle_start_frame);
            return;
        }
        h2_tail_call(ctx, g_ctx, k_tail_protocol_http2_walk_starts);
        return;
    }
    if (w->left || w->mode == k_h2_walk_mode_frame) {
        h2_tail_call(ctx, g_ctx, k_tail_protocol_http2_walk);
    }
}

// k_tail_protocol_http2_walk
SEC("kprobe/http2")
int GUARDED_PROG(obi_protocol_http2_walk, void *, ctx) {
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    h2_walk_t *w = h2_walk_state();
    unsigned char *mem = h2_walk_batch();
    if (!g_ctx || !w || !mem) {
        return 0;
    }

    w->used = sizeof(http2_batch_t);
    w->starts = 0;
    w->next_start = 0;
    w->paused = 0;
    bpf_loop(k_h2_walk_steps_max, h2_frame_walk_step, NULL, 0);

    if (!w->bad && !w->paused && w->left && w->item) {
        w->bad = 1; // out of steps inside a block
    }
    http2_conn_info_data_t *conn =
        bpf_map_lookup_elem(&ongoing_http2_connections, &g_ctx->args.pid_conn);
    if (w->bad || (!w->left && w->mode != k_h2_walk_mode_frame)) {
        h2_walk_finish(g_ctx, w, mem, conn);
    }

    if (w->used > sizeof(http2_batch_t) && !h2_walk_send_batch(g_ctx, w, mem, conn)) {
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_http2_walk_dropped);
        w->poison |= h2_hpack_req_unreliable | h2_hpack_resp_unreliable;
    }
    h2_walk_batch_done(ctx, g_ctx, w);
    return 0;
}

// Counts what the next item of a dropped batch inserts in its table.
static int h2_walk_dropped_step(u32 i, void *ctx) {
    (void)i;
    (void)ctx;
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    h2_walk_t *w = h2_walk_state();
    unsigned char *mem = h2_walk_batch();
    if (!g_ctx || !w || !mem) {
        return 1;
    }
    const u32 at = w->next_left;
    if (at >= w->used) {
        return 1;
    }
    const http2_batch_item_t *item = h2_batch_item_at(mem, at);
    const u32 len = item->len;
    w->next_left =
        at + ((sizeof(*item) + len + k_h2_batch_align_mask) & ~(u32)k_h2_batch_align_mask);
    const u8 kind = item->kind;
    if (kind == k_event_type_k_http2_request) {
        return 0;
    }

    const unsigned char *frame = (const unsigned char *)(item + 1);
    const u8 request = kind == k_event_type_k_http2_request_headers;
    bool ok = false;
    const u32 inserts =
        h2_block_inserts(mem, at + sizeof(*item), h2_frame_payload_len(frame), frame[4], len, &ok);
    http2_conn_info_data_t *conn =
        bpf_map_lookup_elem(&ongoing_http2_connections, &g_ctx->args.pid_conn);
    if (!conn) {
        return 1;
    }
    if (!ok) {
        w->poison |= request ? h2_hpack_req_unreliable : h2_hpack_resp_unreliable;
    } else if (request) {
        conn->req_hpack_lost += inserts;
    } else {
        conn->resp_hpack_lost += inserts;
    }
    return 0;
}

// k_tail_protocol_http2_walk_dropped
// Meesho fork: the ring buffer had no room for the batch. How many table entries
// its blocks insert is all userspace needs to keep the rest of its tables in
// place, so the connection counts them and its next event reports the count.
SEC("kprobe/http2")
int GUARDED_PROG(obi_protocol_http2_walk_dropped, void *, ctx) {
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    h2_walk_t *w = h2_walk_state();
    if (!g_ctx || !w) {
        return 0;
    }
    // the pieces it names are read: an item takes 16 bytes or more of the batch
    const u32 next_left = w->next_left;
    w->next_left = sizeof(http2_batch_t);
    bpf_loop(k_h2_walk_batch_off_max / 16, h2_walk_dropped_step, NULL, 0);
    w->next_left = next_left;

    h2_walk_batch_done(ctx, g_ctx, w);
    return 0;
}

static int h2_walk_start_step(u32 i, void *ctx) {
    (void)i;
    (void)ctx;
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    h2_walk_t *w = h2_walk_state();
    unsigned char *mem = h2_walk_batch();
    if (!g_ctx || !w || !mem) {
        return 1;
    }
    const u32 next = w->next_start;
    if (next >= w->starts) {
        return 1;
    }
    w->next_start = next + 1;
    const h2_walk_start_t *start = &w->start[next & k_h2_walk_starts_mask];
    u32 off = start->off;
    bpf_clamp_umax(off, k_h2_walk_batch_off_max);

    const call_protocol_args_t *args = &g_ctx->args;
    http2_conn_stream_t *key = &g_ctx->stream;
    key->stream_id = start->stream_id;
    tp_info_pid_t *tp_p = NULL;
    http2_grpc_request_t *h2g_info = http2_grpc_begin(key,
                                                      &mem[off],
                                                      start->held,
                                                      (int)start->len,
                                                      w->direction,
                                                      args->ssl,
                                                      args->orig_dport,
                                                      &tp_p);
    if (!h2g_info || !tp_p) {
        return 0;
    }
    if (w->direction == TCP_SEND) {
        http2_grpc_start_client(key, h2g_info, tp_p, args->ssl, args->orig_dport);
    } else {
        http2_grpc_start_finalize_server(key, h2g_info, tp_p, 0, args->ssl, args->orig_dport);
    }
    return 0;
}

// k_tail_protocol_http2_walk_starts
SEC("kprobe/http2")
int GUARDED_PROG(obi_protocol_http2_walk_starts, void *, ctx) {
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    if (!g_ctx) {
        return 0;
    }
    bpf_loop(k_h2_walk_starts_max, h2_walk_start_step, NULL, 0);
    h2_walk_resume(ctx, g_ctx);
    return 0;
}

// Walks the frames of a send or read that h2_flow_enter placed, where the bytes
// are: nothing is copied, and no parser asked what they are.
static __always_inline void h2_walk_frames(void *ctx,
                                           http2_conn_info_data_t *conn,
                                           const pid_connection_info_t *pid_conn,
                                           const void *src,
                                           u32 segs,
                                           u32 len,
                                           u32 seq,
                                           u8 direction,
                                           u16 orig_dport,
                                           struct sock *sk) {
    grpc_frames_ctx_t *g_ctx = grpc_ctx();
    if (!g_ctx) {
        return;
    }
    g_ctx->has_prev_info = 0;
    g_ctx->terminate_search = 0;
    g_ctx->pos = 0;
    g_ctx->saved_buf_pos = 0;
    g_ctx->saved_stream_id = 0;
    g_ctx->stream.pid_conn = *pid_conn;

    call_protocol_args_t *args = &g_ctx->args;
    args->pid_conn = *pid_conn;
    args->protocol_type = k_protocol_type_unknown;
    args->ssl = NO_SSL;
    args->direction = direction;
    args->packet_type = 0;
    args->protocols = k_protocol_selector_all;
    args->skip_tp_parsing = 0;
    args->use_bpf_loop = 0;
    args->wire_tp_found = 0;
    args->bytes_len = (int)len;
    args->orig_dport = orig_dport;
    args->u_buf = 0;
    args->self_ref_parent_id = 0;
    args->sock_ptr = (u64)sk;
    args->lw_thread = k_lw_thread_none;
    args->user_buf = segs ? 0 : (u64)src;
    args->user_len = len;
    args->iov_segs = segs;
    args->iov = segs ? (u64)src : 0;
    args->total_len = len;
    args->readable_len = len;
    args->seq = seq;
    args->seq_valid = k_seq_exact;

    if (h2_walk_begin(g_ctx, conn)) {
        h2_tail_call(ctx, g_ctx, k_tail_protocol_http2_walk);
    }
}
