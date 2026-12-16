// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>

enum { k_skip_loopback_ports_max = 8 };

// Meesho fork: server ports whose loopback connections are not observed, 0
// where unused. Such a connection never leaves its pod, like a proxy asking the
// filter process beside it about every request, yet both of its ends would cost
// as much as a call to another service.
volatile const u16 g_skip_loopback_ports[k_skip_loopback_ports_max] = {};

static __always_inline bool is_skip_loopback_port(const volatile u16 *ports, u16 port) {
    for (u8 i = 0; i < k_skip_loopback_ports_max; i++) {
        if (ports[i] && ports[i] == port) {
            return true;
        }
    }
    return false;
}

// 127.0.0.0/8 as an IPv4-mapped address, or ::1
static __always_inline bool is_loopback_addr(const u8 *addr) {
    u8 low = 0;
    for (u8 i = 0; i < 10; i++) {
        low |= addr[i];
    }
    if (low) {
        return false;
    }
    if (addr[10] == 0xff && addr[11] == 0xff) {
        return addr[12] == 127;
    }
    return !(addr[10] | addr[11] | addr[12] | addr[13] | addr[14]) && addr[15] == 1;
}

// Whether conn is a loopback connection to one of ports. Either port may be the
// server's: both ends of the connection are seen on one host.
static __always_inline bool is_skipped_loopback(const volatile u16 *ports,
                                                const connection_info_t *conn) {
    if (!is_skip_loopback_port(ports, conn->s_port) &&
        !is_skip_loopback_port(ports, conn->d_port)) {
        return false;
    }
    return is_loopback_addr(conn->s_addr) && is_loopback_addr(conn->d_addr);
}
