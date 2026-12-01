// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>

#include <common/connection_info.h>
#include <common/sockaddr.h>

#include <maps/fd_socket_conn_mem.h>

enum { k_inode_type_mask = 0170000, k_inode_type_socket = 0140000 };

// The connection behind one of the current process's socket fds, read from its
// fd table, in socket order (s is the local side). For fds the process never
// accept()ed or connect()ed while OBI was watching: connections a Node.js cluster
// primary hands to its workers over SCM_RIGHTS, or sockets opened before OBI
// attached. The result lives in per-CPU scratch memory (callers inline into
// programs close to the BPF stack limit) and is valid until the next call.
static __always_inline connection_info_t *current_fd_connection(const s32 fd) {
    if (fd < 0) {
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
    if (!fdt || (u32)fd >= BPF_CORE_READ(fdt, max_fds)) {
        return 0;
    }

    struct file **fd_arr = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    bpf_probe_read_kernel(&file, sizeof(file), fd_arr + (u32)fd);
    if (!file) {
        return 0;
    }

    // private_data is a struct socket only for socket files
    const u16 mode = BPF_CORE_READ(file, f_inode, i_mode);
    if ((mode & k_inode_type_mask) != k_inode_type_socket) {
        return 0;
    }

    struct socket *socket = BPF_CORE_READ(file, private_data);
    struct sock *sk = socket ? BPF_CORE_READ(socket, sk) : NULL;
    if (!sk) {
        return 0;
    }

    connection_info_t *conn = fd_socket_conn_mem();
    if (!conn) {
        return 0;
    }

    __builtin_memset(conn, 0, sizeof(*conn));
    if (!parse_sock_info(sk, conn)) {
        return 0;
    }

    return conn;
}

// The same connection, sorted the way fd_to_connection and the trace maps key it.
static __always_inline const connection_info_t *connection_for_current_fd(const s32 fd) {
    connection_info_t *conn = current_fd_connection(fd);
    if (conn) {
        sort_connection_info(conn);
    }
    return conn;
}
