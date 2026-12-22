// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#pragma once

#include <bpfcore/utils.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_builtins.h>

#include <common/h2_defs.h>
#include <common/globals.h>
#include <common/go_addr_key.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/sampling.h>
#include <common/strings.h>
#include <common/trace_helpers.h>
#include <common/trace_util.h>
#include <common/tracing.h>
#include <common/tp_info.h>

#include <gotracer/go_offsets.h>

#include <gotracer/maps/handled_by_go.h>

#include <logger/bpf_dbg.h>

#include <maps/go_kernel_server_tp.h>
#include <maps/incoming_trace_map.h>

#include <pid/pid_helpers.h>

enum { W3C_KEY_LENGTH = 11, W3C_VAL_LENGTH = 55 };

static unsigned char tp_encoded[] = {
    0x4d, 0x83, 0x21, 0x6b, 0x1d, 0x85, 0xa9, 0x3f}; // hpack encoded "traceparent"

// Temporary information about a function invocation. It stores the invocation time of a function
// as well as the value of registers at the invocation time. This way we can retrieve them at the
// return uprobes so we can know the values of the function arguments (which are passed as registers
// since Go 1.17).
// This element is created in the function start probe and stored in the ongoing_http_requests hashmaps.
// Then it is retrieved in the return uprobes and used to know the HTTP call duration as well as its
// attributes (method, path, and status code).

typedef struct goroutine_metadata_t {
    go_addr_key_t parent;
    u64 timestamp;
    // The goroutine serving the request this goroutine works for (0: none), and when that goroutine
    // started the line of goroutines leading here. Both are settled when the goroutine is created: the
    // goroutines in between may exit, and their addresses be reused, long before this one makes a call.
    u64 request;
    u64 request_born;
    // That request's trace context, for the calls made after it was answered. Empty for a goroutine that may work for
    // others too.
    tp_info_t request_tp;
} goroutine_metadata;

// How long after a request started the work it left running still counts as its own.
enum { k_go_work_after_reply_ns = 10ULL * 1000 * 1000 * 1000 };

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t);        // key: pointer to the goroutine
    __type(value, goroutine_metadata); // value: timestamp of the goroutine creation
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ongoing_goroutines SEC(".maps");

typedef struct http_server_connection {
    connection_info_t conn;
    u32 _pad;
    u64 net_conn; // net.Conn data pointer; zero for HTTP/2 stream handlers
} http_server_connection_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // key: pointer to the request goroutine
    __type(value, http_server_connection_t);
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} ongoing_server_connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t);   // key: concrete net.Conn pointer
    __type(value, go_addr_key_t); // the connection's serving goroutine
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} server_conn_goroutines SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // key: pointer to the request goroutine
    __type(value, connection_info_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
} ongoing_client_connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // key: pointer to the goroutine
    __type(value, tp_info_t);   // value: traceparent info
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} go_trace_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // key: goroutine
    __type(value, void *);      // the transport *
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
} ongoing_grpc_operate_headers SEC(".maps");

typedef struct grpc_transports {
    connection_info_t conn;
    u8 type;
    u8 pad[3];
    tp_info_t tp;
} grpc_transports_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // key: the transport
    __type(value, grpc_transports_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
} ongoing_grpc_transports SEC(".maps");

#define SQL_CONN_TYPE_DATABASE_SQL 0 // database/sql (mysql, pq)
#define SQL_CONN_TYPE_PGX 1          // github.com/jackc/pgx/v5

typedef struct sql_func_invocation {
    u64 start_monotime_ns;
    u64 sql_param;
    u64 query_len;
    u64 driver_conn_ptr;
    tp_info_t tp;
    connection_info_t conn;
    u8 _pad[4];
} sql_func_invocation_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, go_addr_key_t); // key: pointer to the request goroutine
    __type(value, sql_func_invocation_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
} ongoing_sql_queries SEC(".maps");

typedef struct grpc_header_field {
    u8 *key_ptr;
    u64 key_len;
    u8 *val_ptr;
    u64 val_len;
    u64 sensitive;
} grpc_header_field_t;

static __always_inline void
go_addr_key_from_id_and_pid(go_addr_key_t *current, void *addr, const u32 pid) {
    current->addr = (u64)addr;
    current->pid = pid;
}

static __always_inline void go_addr_key_from_id(go_addr_key_t *current, void *addr) {
    const u64 pid_tid = bpf_get_current_pid_tgid();
    const u32 pid = pid_from_pid_tgid(pid_tid);

    go_addr_key_from_id_and_pid(current, addr, pid);
}

// A new goroutine works for the request its creator serves or, failing that, works for.
// one_job tells that the goroutine was started for one piece of work, which stays its request's once that is answered
static __always_inline void inherit_request(goroutine_metadata *metadata, bool one_job) {
    const tp_info_t *serving = bpf_map_lookup_elem(&go_trace_map, &metadata->parent);
    if (serving) {
        metadata->request = metadata->parent.addr;
        metadata->request_born = metadata->timestamp;
        if (one_job) {
            metadata->request_tp = *serving;
        }
        return;
    }

    const goroutine_metadata *creator = bpf_map_lookup_elem(&ongoing_goroutines, &metadata->parent);
    if (creator) {
        metadata->request = creator->request;
        metadata->request_born = creator->request_born;
        if (one_job) {
            metadata->request_tp = creator->request_tp;
        }
    }
}

enum offsets : u8 {
    k_g_m_off = 0x30, // g.m, laid out in go_runtime.c
};

// The goroutine that the thread with scheduler stack g0 runs, 0 when it runs none. g0 and that goroutine both
// point to the thread's m, so an offset that is not m.curg's reads as none and never as another goroutine.
static __always_inline u64 goroutine_on_thread(u64 g0, u64 curg_pos) {
    u64 m = 0, m_g0 = 0, curg = 0, curg_m = 0;
    if (!curg_pos || curg_pos == (u64)-1) {
        return 0;
    }
    if (bpf_probe_read_user(&m, sizeof(m), (void *)(g0 + k_g_m_off)) || !m) {
        return 0;
    }
    if (bpf_probe_read_user(&m_g0, sizeof(m_g0), (void *)m) ||
        m_g0 != g0) { // m.g0 is its first field
        return 0;
    }
    if (bpf_probe_read_user(&curg, sizeof(curg), (void *)(m + curg_pos)) || !curg || curg == g0) {
        return 0;
    }
    if (bpf_probe_read_user(&curg_m, sizeof(curg_m), (void *)(curg + k_g_m_off)) || curg_m != m) {
        return 0;
    }
    return curg;
}

// The goroutine serving the request that current works for, at any depth of goroutine nesting.
static __always_inline u64 find_parent_goroutine(go_addr_key_t *current) {
    if (!current) {
        return 0;
    }

    if (bpf_map_lookup_elem(&go_trace_map, current)) { // this goroutine serves the request itself
        return current->addr;
    }

    const goroutine_metadata *metadata = bpf_map_lookup_elem(&ongoing_goroutines, current);
    if (!metadata || !metadata->request) {
        return 0;
    }

    const go_addr_key_t request = {.addr = metadata->request, .pid = current->pid};
    const tp_info_t *p_inv = bpf_map_lookup_elem(&go_trace_map, &request);
    // a goroutine belongs to the request its creator served when it was created. A request that
    // started later on the creator's goroutine (Go reuses them) is another request.
    if (!p_inv || p_inv->ts > metadata->request_born) {
        return 0;
    }

    bpf_dbg_printk("Found parent, r_addr=%lx", request.addr);
    return request.addr;
}

static __always_inline u64 find_parent_goroutine_in_chain(go_addr_key_t *current) {
    if (!current) {
        return 0;
    }

    // Let's find the parent scope
    goroutine_metadata *g_metadata =
        (goroutine_metadata *)bpf_map_lookup_elem(&ongoing_goroutines, current);
    if (g_metadata) {
        // Lookup now to see if the parent was a request
        return g_metadata->parent.addr;
    }

    return 0;
}

static __always_inline void decode_go_traceparent(const unsigned char *buf,
                                                  unsigned char *trace_id,
                                                  unsigned char *span_id,
                                                  unsigned char *flags) {
    const unsigned char *t_id = buf + 2 + 1; // strlen(ver) + strlen("-")
    const unsigned char *s_id =
        buf + 2 + 1 + 32 + 1; // strlen(ver) + strlen("-") + strlen(trace_id) + strlen("-")
    const unsigned char *f_id =
        buf + 2 + 1 + 32 + 1 + 16 +
        1; // strlen(ver) + strlen("-") + strlen(trace_id) + strlen("-") + strlen(span_id) + strlen("-")

    decode_hex(trace_id, t_id, TRACE_ID_CHAR_LEN);
    decode_hex(span_id, s_id, SPAN_ID_CHAR_LEN);
    decode_hex(flags, f_id, FLAGS_CHAR_LEN);
}

static __always_inline void tp_from_parent(tp_info_t *tp, tp_info_t *parent) {
    *((u64 *)tp->trace_id) = *((u64 *)parent->trace_id);
    *((u64 *)(tp->trace_id + 8)) = *((u64 *)(parent->trace_id + 8));
    *((u64 *)tp->parent_id) = *((u64 *)parent->span_id);
    tp->flags = parent->flags;
}

static __always_inline void tp_clone(tp_info_t *dest, tp_info_t *src) {
    *((u64 *)dest->trace_id) = *((u64 *)src->trace_id);
    *((u64 *)(dest->trace_id + 8)) = *((u64 *)(src->trace_id + 8));
    *((u64 *)dest->span_id) = *((u64 *)src->span_id);
    *((u64 *)dest->parent_id) = *((u64 *)src->parent_id);
    dest->flags = src->flags;
}

// kernel_tp: with OTEL_EBPF_GO_KPROBE_SPANS, the kernel-side server span of this request when the caller
// knows it (gRPC: by connection and stream). HTTP/1 finds it by the goroutine that read the request.
static __always_inline void server_trace_parent(void *goroutine_addr,
                                                tp_info_t *tp,
                                                tp_info_t *found_tp,
                                                const tp_info_t *kernel_tp) {
    tp->ts = bpf_ktime_get_ns();
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);
    if (found_tp) {
        bpf_dbg_printk("Decoded from existing traceparent");
        __builtin_memcpy(tp, found_tp, sizeof(tp_info_t));
        sample_remote_child(tp);
    } else {
        http_server_connection_t *info = bpf_map_lookup_elem(&ongoing_server_connections, &g_key);
        u8 found_info = 0;

        if (info) {
            connection_info_t conn = info->conn;
            // Must sort here, Go connection info retains the original ordering.
            sort_connection_info(&conn);

            // First we look-up if we have information passed down to us from
            // TCP/IP context propagation.
            tp_info_pid_t *existing_tp = bpf_map_lookup_elem(&incoming_trace_map, &conn);
            if (existing_tp) {
                bpf_dbg_printk("Found incoming (TCP) tp for server request");
                found_info = 1;
                tp_from_parent(tp, &existing_tp->tp);
                bpf_map_delete_elem(&incoming_trace_map, &conn);
            } else {
                // If not, we then look up the information in the black-box context map - same node.
                bpf_dbg_printk("Looking up traceparent for connection info");
                tp_info_pid_t *tp_p = trace_info_for_connection(&conn, TRACE_TYPE_CLIENT);
                if (!disable_black_box_cp && tp_p) {
                    if (correlated_request_with_current(tp_p)) {
                        bpf_dbg_printk("Found traceparent from trace map, another process.");
                        found_info = 1;
                        tp_from_parent(tp, &tp_p->tp);
                    }
                }
            }
        }

        if (!found_info) {
            bpf_dbg_printk("No traceparent in headers, generating");
            urand_bytes(tp->trace_id, TRACE_ID_SIZE_BYTES);
            *((u64 *)tp->parent_id) = 0;
            sample_new_trace(tp);
        } else {
            sample_remote_child(tp);
        }
    }

    urand_bytes(tp->span_id, SPAN_ID_SIZE_BYTES);
    if (g_go_kprobe_goroutines) {
        // the kernel probes make this request's span: the request takes its ids, so every call it makes
        // names that span as its parent
        if (!kernel_tp) {
            kernel_tp = bpf_map_lookup_elem(&go_kernel_server_tp, &g_key);
        }
        if (kernel_tp && valid_trace(kernel_tp->trace_id)) {
            tp_clone(tp, (tp_info_t *)kernel_tp);
        }
        bpf_map_delete_elem(&go_kernel_server_tp, &g_key);
    }
    // found_tp memcpy clobbered ts; reset before go_trace_map store
    tp->ts = bpf_ktime_get_ns();
    if (go_probes_attached(get_offsets_table())) {
        bpf_map_update_elem(&go_trace_map, &g_key, tp, BPF_ANY);
    }

    if (g_bpf_debug) {
        unsigned char tp_buf[TP_MAX_VAL_LENGTH];
        make_tp_string(tp_buf, tp);
        bpf_dbg_printk("tp_buf=[%s]", tp_buf);
    }
}

// The trace context of the request that current works for: the request being served or, once it was answered,
// the one its goroutine was started for. now bounds how long work left running still counts as the request's.
static __always_inline tp_info_t *request_trace_of_goroutine(go_addr_key_t *current, u64 now) {
    const u64 serving = find_parent_goroutine(current);
    if (serving) {
        const go_addr_key_t request = {.addr = serving, .pid = current->pid};
        return bpf_map_lookup_elem(&go_trace_map, &request);
    }

    goroutine_metadata *metadata = bpf_map_lookup_elem(&ongoing_goroutines, current);
    if (!metadata || !metadata->request || !valid_trace(metadata->request_tp.trace_id)) {
        return 0;
    }
    if (now - metadata->request_tp.ts > k_go_work_after_reply_ns) {
        return 0;
    }

    return &metadata->request_tp;
}

static __always_inline tp_info_t *tp_info_from_parent_go(go_addr_key_t *g_key, u64 *parent_found) {
    tp_info_t *tp = 0;

    const u64 parent_id = find_parent_goroutine(g_key);
    go_addr_key_t p_key = {};
    go_addr_key_from_id(&p_key, (void *)parent_id);

    if (parent_id) { // we found a parent request
        tp = (tp_info_t *)bpf_map_lookup_elem(&go_trace_map, &p_key);
    }

    if (tp) {
        bpf_dbg_printk("Found parent request, tp=%llx", tp);
        if (parent_found) {
            *parent_found = parent_id;
        }
    }

    return tp;
}

static __always_inline void update_tp_parent_go(go_addr_key_t *gp_key, tp_info_t *tp) {
    bpf_map_update_elem(&go_trace_map, gp_key, tp, BPF_ANY);
}

static __always_inline u8 client_trace_parent(void *goroutine_addr, tp_info_t *tp_i) {
    u8 found_trace_id = 0;

    // We set the time of the current client trace parent
    tp_i->ts = bpf_ktime_get_ns();

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    // We first check for Cloud web databases (like snowflake), which wrap HTTP calls with SQL
    // statements.
    if (!found_trace_id) {
        sql_func_invocation_t *invocation = bpf_map_lookup_elem(&ongoing_sql_queries, &g_key);
        if (invocation) {
            tp_from_parent(tp_i, &invocation->tp);
            found_trace_id = 1;
        }
    }

    if (!found_trace_id) {
        tp_info_t *tp = request_trace_of_goroutine(&g_key, tp_i->ts);

        if (tp) {
            if (should_be_in_same_transaction(tp, tp_i)) {
                tp_from_parent(tp_i, tp);
                found_trace_id = 1;
            } else {
                bpf_dbg_printk("Parent and child are too far apart, ignoring parent trace_id");
            }
        }

        if (!found_trace_id) {
            urand_bytes(tp_i->trace_id, TRACE_ID_SIZE_BYTES);
            bpf_memset(tp_i->parent_id, 0, sizeof(tp_i->parent_id));
            sample_new_trace(tp_i);
        }
    }

    urand_bytes(tp_i->span_id, SPAN_ID_SIZE_BYTES);

    return found_trace_id;
}

// Returns false when any user memory read fails. Such reads fail transiently, e.g. while
// NUMA balancing has the page marked PROT_NONE, and must not yield a zeroed address.
static __always_inline bool read_ip_and_port(void *src, u8 *dst_ip, u16 *dst_port) {
    s64 addr_len = 0;
    void *addr_ip = 0;
    off_table_t *ot = get_offsets_table();
    const u64 ip_ptr_pos = go_offset_of(ot, (go_offset){.v = _tcp_addr_ip_ptr_pos});

    if (bpf_probe_read_user(
            dst_port,
            sizeof(*dst_port),
            (void *)(src + go_offset_of(ot, (go_offset){.v = _tcp_addr_port_ptr_pos})))) {
        return false;
    }

    if (bpf_probe_read_user(&addr_ip, sizeof(addr_ip), (void *)(src + ip_ptr_pos))) {
        return false;
    }

    if (!addr_ip) {
        return true;
    }

    if (bpf_probe_read_user(&addr_len, sizeof(addr_len), (void *)(src + ip_ptr_pos + 8))) {
        return false;
    }

    if (addr_len == 4) {
        bpf_memcpy(dst_ip, ip4ip6_prefix, sizeof(ip4ip6_prefix));
        return bpf_probe_read_user(dst_ip + sizeof(ip4ip6_prefix), 4, addr_ip) == 0;
    }

    if (addr_len == 16) {
        return bpf_probe_read_user(dst_ip, 16, addr_ip) == 0;
    }

    return true;
}

static __always_inline u8 get_conn_info_from_fd(void *fd_ptr,
                                                connection_info_t *info,
                                                const bool mark_handled) {
    if (fd_ptr) {
        void *laddr_ptr = 0;
        void *raddr_ptr = 0;
        off_table_t *ot = get_offsets_table();
        const u64 fd_laddr_pos = go_offset_of(ot, (go_offset){.v = _fd_laddr_pos});

        bpf_probe_read_user(
            &laddr_ptr, sizeof(laddr_ptr), (void *)(fd_ptr + fd_laddr_pos + 8)); // find laddr
        bpf_probe_read_user(
            &raddr_ptr,
            sizeof(raddr_ptr),
            (void *)(fd_ptr + go_offset_of(ot, (go_offset){.v = _fd_raddr_pos}) + 8)); // find raddr

        bpf_dbg_printk("laddr_field_ptr=%llx, laddr_ptr=%llx, raddr_ptr=%llx",
                       fd_ptr + fd_laddr_pos + 8, //laddr_field_ptr
                       laddr_ptr,
                       raddr_ptr);
        if (laddr_ptr && raddr_ptr) {
            // A failed read must not leave a partially filled connection (e.g. a zeroed
            // address): it would not match the key this connection has elsewhere.
            if (!read_ip_and_port(laddr_ptr, info->s_addr, &info->s_port) ||
                !read_ip_and_port(raddr_ptr, info->d_addr, &info->d_port)) {
                bpf_memset(info, 0, sizeof(*info));
                return 0;
            }

            //dbg_print_http_connection_info(info);

            // IMPORTANT: Unlike kprobes, where we track the sorted connection info
            // in Go we keep the original connection info order, since we only need it
            // sorted when we make server requests or when we populate the trace_map for
            // black box context propagation.

            if (mark_handled) {
                store_go_handled_connection_info(info);
            }

            return 1;
        }
    }

    return 0;
}

static __always_inline void *fd_ptr_from_conn(void *conn_ptr) {
    if (conn_ptr) {
        void *fd_ptr = 0;
        off_table_t *ot = get_offsets_table();

        bpf_probe_read_user(
            &fd_ptr,
            sizeof(fd_ptr),
            (void *)(conn_ptr + go_offset_of(ot, (go_offset){.v = _conn_fd_pos}))); // find fd

        return fd_ptr;
    }

    return 0;
}

static __always_inline bool socket_cookie_from_go_fd(void *fd_ptr, u64 *cookie) {
    if (!fd_ptr || !cookie) {
        return false;
    }

    off_table_t *ot = get_offsets_table();
    const u64 pfd_pos = go_offset_of(ot, (go_offset){.v = _net_fd_pfd_pos});
    const u64 sysfd_pos = go_offset_of(ot, (go_offset){.v = _poll_fd_sysfd_pos});
    if (pfd_pos == (u64)-1 || sysfd_pos == (u64)-1) {
        return false;
    }

    s64 fd = -1;
    if (bpf_probe_read_user(&fd, sizeof(fd), fd_ptr + pfd_pos + sysfd_pos) != 0 || fd < 0 ||
        fd > 0xffffffffLL) {
        return false;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
    if (!fdt || (u32)fd >= BPF_CORE_READ(fdt, max_fds)) {
        return false;
    }

    struct file **fd_arr = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    bpf_probe_read_kernel(&file, sizeof(file), fd_arr + (u32)fd);
    if (!file) {
        return false;
    }

    struct socket *socket = BPF_CORE_READ(file, private_data);
    struct sock *sk = socket ? BPF_CORE_READ(socket, sk) : NULL;
    if (!sk) {
        return false;
    }

    *cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
    return *cookie != 0;
}

// HTTP black-box context propagation
static __always_inline u8 get_conn_info(void *conn_ptr, connection_info_t *info) {
    if (conn_ptr) {
        void *fd_ptr = fd_ptr_from_conn(conn_ptr);
        bpf_dbg_printk("Found fd, fd_ptr=%llx", fd_ptr);

        if (fd_ptr) {
            return get_conn_info_from_fd(fd_ptr, info, true);
        }
    }

    return 0;
}

static __always_inline bool go_interface_type_matches(const void *itab, u64 expected_itab) {
    if (!itab || !expected_itab) {
        return 0;
    }

    void *actual_type = NULL;
    void *expected_type = NULL;
    if (bpf_probe_read_user(
            &actual_type, sizeof(actual_type), (const void *)((u64)itab + sizeof(void *))) != 0) {
        return 0;
    }

    if (bpf_probe_read_user(&expected_type,
                            sizeof(expected_type),
                            (const void *)(expected_itab + sizeof(void *))) != 0) {
        return 0;
    }

    return actual_type && actual_type == expected_type;
}

// Follows the leading net.Conn field of each wrapper around a connection (gRPC's syscallConn, TLS,
// cmux.MuxConn and similar) and reads socket fields only from a verified TCPConn.
static __always_inline bool
tcp_conn_info_from_iface(void *iface, connection_info_t *conn, const bool mark_handled) {
    enum { k_max_conn_depth = 6 };
    off_table_t *ot = get_offsets_table();
    const u64 tcp_type = go_offset_of(ot, (go_offset){.v = _tcp_conn_type_addr});
    if (!tcp_type) {
        return false;
    }

    for (u8 depth = 0; depth < k_max_conn_depth; depth++) {
        void *itab = NULL;
        void *ptr = NULL;
        if (bpf_probe_read_user(&itab, sizeof(itab), iface) != 0 || !itab) {
            return false;
        }
        if (bpf_probe_read_user(&ptr, sizeof(ptr), iface + k_go_iface_data_offset) != 0 || !ptr) {
            return false;
        }
        if (go_interface_type_matches(itab, tcp_type)) {
            get_conn_info_from_fd(fd_ptr_from_conn(ptr), conn, mark_handled);
            return true;
        }
        iface = ptr;
    }
    return false;
}

static __always_inline void *unwrap_tls_conn_info(void *conn_ptr, void *tls_state) {
    if (conn_ptr && tls_state) {
        void *c_ptr = 0;
        bpf_probe_read(&c_ptr, sizeof(c_ptr), conn_ptr); // unwrap conn

        bpf_dbg_printk("unwrapped conn, c_ptr=%llx", c_ptr);

        if (c_ptr) {
            return c_ptr + 8;
        }
    }

    return conn_ptr;
}

static __always_inline void process_meta_frame_headers(void *frame, tp_info_t *tp) {
    if (!frame) {
        return;
    }

    off_table_t *ot = get_offsets_table();

    void *fields = 0;
    const u64 fields_off = go_offset_of(ot, (go_offset){.v = _meta_headers_frame_fields_ptr_pos});
    bpf_probe_read(&fields, sizeof(fields), (void *)(frame + fields_off));
    u64 fields_len = 0;
    bpf_probe_read(&fields_len, sizeof(fields_len), (void *)(frame + fields_off + 8));
    bpf_dbg_printk("fields=%llx, fields_len=%d", fields, fields_len);
    if (fields && fields_len > 0) {
        // 32: gRPC HEADERS + forwarded metadata + tpinjector-appended TP
        for (u8 i = 0; i < 32; i++) {
            if (i >= fields_len) {
                break;
            }
            void *field_ptr = fields + (i * sizeof(grpc_header_field_t));
            grpc_header_field_t field = {};
            bpf_probe_read(&field, sizeof(grpc_header_field_t), field_ptr);
            if (field.key_len == W3C_KEY_LENGTH && field.val_len == W3C_VAL_LENGTH) {
                unsigned char temp[W3C_VAL_LENGTH];

                bpf_probe_read(&temp, W3C_KEY_LENGTH, field.key_ptr);
                if (stricmp((const char *)temp, "traceparent", W3C_KEY_LENGTH)) {
                    //bpf_dbg_printk("found grpc traceparent header");
                    bpf_probe_read(&temp, W3C_VAL_LENGTH, field.val_ptr);
                    decode_go_traceparent(temp, tp->trace_id, tp->parent_id, &tp->flags);
                    break;
                }
            }
        }
    }
}

// Reads the StreamID of the HeadersFrameParam passed to
// (*Framer).WriteHeaders, in golang.org/x/net/http2 and in net/http's copies.
//
// Counting the receiver, the call needs at least 11 integer argument registers.
// amd64 offers 9, so Go assigns the struct entirely to the stack, with StreamID
// as its first field one word above SP (the CALL instruction pushed the return
// address). BX may still hold it from the caller, but is not an argument: Go
// does not keep it when the function starts again after its stack has grown.
// arm64 offers 16 (R0-R15), so the struct fits in registers there and StreamID
// stays in R1.
// https://github.com/golang/go/blob/master/src/cmd/compile/abi-internal.md
static __always_inline u64 golang_stream_id(struct pt_regs *ctx) {
#ifdef __TARGET_ARCH_x86
    enum { k_stream_id_offset = 0x8 };
    const void *sp = (const void *)PT_REGS_SP(ctx);

    // StreamID is a u32; reading it as such avoids depending on the struct's
    // alignment padding.
    u32 stream_id = 0;
    if (bpf_probe_read_user(&stream_id, sizeof(stream_id), sp + k_stream_id_offset) != 0) {
        bpf_dbg_printk("couldn't read stream_id");
        return 0;
    }

    return stream_id;
#else
    return (u64)GO_PARAM2(ctx);
#endif
}

static __always_inline u32
http2_frame_stream_id(const unsigned char header[k_h2_frame_header_len]) {
    return ((u32)(header[5] & 0x7f) << 24) | ((u32)header[6] << 16) | ((u32)header[7] << 8) |
           header[8];
}

// framer_headers_stream_id is the stream of the HEADERS frame a Framer has built and not written yet, 0 when that
// frame is of another type.
static __always_inline u32 framer_headers_stream_id(off_table_t *ot, void *framer) {
    const u64 framer_w_pos = go_offset_of(ot, (go_offset){.v = _framer_w_pos});
    void *buf = 0;
    unsigned char header[k_h2_frame_header_len] = {};
    if (!framer || framer_w_pos == (u64)-1 ||
        bpf_probe_read_user(
            &buf, sizeof(buf), framer + framer_w_pos + 2 * k_go_iface_data_offset) != 0 ||
        !buf || bpf_probe_read_user(header, sizeof(header), buf) != 0 ||
        header[3] != k_h2_frame_headers) {
        return 0;
    }
    return http2_frame_stream_id(header);
}
